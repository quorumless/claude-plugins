import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { OpenQuestionsQuestion as Question, OpenQuestionsStatus as Status } from '../types'

const questions = atom({ plugin: 'open-questions', key: 'questions' } as const, [])
const explaining = atom({ plugin: 'open-questions', key: 'explaining' } as const, [])

const PANE = 'open-questions'
const ASK = 'mcp__open-questions__ask_question'
const CLOSE = 'mcp__open-questions__close_question'
const CLOSED: Status[] = ['answered', 'ignored', 'superseded']
const MAX_SESSIONS = 200

const INSTRUCTIONS = `# Open questions
Before you ask the user anything that needs their decision, register it with the open-questions ask_question tool (topic, question, short context, 2-4 options, the one you recommend), then ask it in your reply by its id, e.g. "Q3: ...?". Ids are never renumbered or reused.
When the user answers in chat, or a question no longer applies, call close_question.
A message "Qn: postponed" or "Qn: ignored" means: do not act on Qn until the user brings it up again.`

const str = (v: unknown) => (typeof v === 'string' ? v.trim() : '')
const mentionsId = (text: string, id: string) => new RegExp(`\\b${id}\\b`).test(text)

/** Lines of `text` ending in "?", outside fenced code, inline code, blockquotes and quoted strings. */
function questionLines(text: string): string[] {
  let inFence = false
  const found: string[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (/^(```|~~~)/.test(line)) {
      inFence = !inFence
      continue
    }
    if (inFence || line.startsWith('>')) continue
    const bare = line
      .replace(/`[^`]*`/g, '')
      .replace(/"[^"]*"|“[^”]*”/g, '')
      .replace(/[\s*_]+$/, '')
    if (bare.endsWith('?')) found.push(line)
  }
  return found
}

// ponytail: count-based, so a turn that registered N questions covers N unlabelled question lines
let registeredThisTurn = 0
let nudged = false

async function save($: EngineInterface, fn: (list: Question[]) => Question[]) {
  await update($, questions, fn)
  const list = await read($, questions)
  // ponytail: whole list rewritten on every change; fine for tens of questions per session
  if (list.length > 0) await $.store.set(await $.session.id(), { at: Date.now(), list }).catch(() => $.ui.toast('open-questions: could not save the list'))
  const open = list.filter(q => q.status === 'open').length
  const toSend = list.filter(q => q.pending).length
  $.ui.status(
    open + toSend === 0
      ? undefined
      : [open ? `? ${open} open question${open === 1 ? '' : 's'}` : '', toSend ? `${toSend} to send` : ''].filter(Boolean).join(' · '),
  )
  // Everything answered and sent: the pane has nothing left to ask, so it goes (postponed ones don't hold it open).
  if (open + toSend === 0 && (await $.ui.panes()).some(pane => pane.id === PANE)) await $.ui.close({ id: PANE })
}

// Delivery: the decision lines go into the prompt box, the user reads and sends them (auto mode counts only their own message as consent).
async function fillPending($: EngineInterface) {
  const lines = (await read($, questions)).flatMap(q => (q.pending ? [q.pending] : []))
  const box = (await $.prompt.read()).text
  const missing = lines.filter(l => !box.includes(l))
  if (missing.length === 0) return
  const filled = await $.prompt.fill({ text: (box && !box.endsWith('\n') ? '\n' : '') + missing.join('\n'), mode: 'append' })
  if (!filled.isFilled) $.ui.toast('open-questions: the prompt box is busy; use "Put in prompt" in /q later')
}

async function decide($: EngineInterface, q: Question, status: Status, answer?: string) {
  const head = `${q.id} (${q.topic})`
  const pending =
    status === 'answered' ? `${head}: answer: ${answer}` : status === 'ignored' ? `${head}: ignored, not relevant, take no action` : `${head}: postponed, don't act on it yet`
  await save($, list => list.map(x => (x.id === q.id ? { ...x, status, answer, pending } : x)))
  await fillPending($)
}

async function explain($: EngineInterface, q: Question) {
  await update($, explaining, ids => [...ids, q.id])
  const options = q.options.map(o => `- ${o.label}: ${o.description}`).join('\n')
  let explanation: string
  try {
    const r = await $.model.fork({
      prompt:
        `Side question from the user, answer only this and take no action: explain open question ${q.id} (${q.topic}): "${q.question}"\n` +
        `Options:\n${options}\nIn under 150 words: what is being decided, what each option means in practice, and why you recommend ${q.recommended}.`,
    })
    explanation = r.isAnswered ? r.text : `Could not explain (${r.reason}).`
  } catch (err) {
    explanation = `Could not explain (${String(err)}).`
  } finally {
    await update($, explaining, ids => ids.filter(id => id !== q.id))
  }
  await save($, list => list.map(x => (x.id === q.id ? { ...x, explanation } : x)))
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    const sessionId = await $.session.id()
    const saved = await $.store.get(sessionId)
    const savedList = Array.isArray(saved) ? saved : (saved as { list?: unknown } | undefined)?.list // bare array: 0.1.0 before timestamps
    await save($, () => (Array.isArray(savedList) ? (savedList as Question[]) : []))
    // ponytail: keeps the MAX_SESSIONS most recently saved lists, well under the 4 MiB store cap
    const others = (await $.store.keys()).filter(k => k !== sessionId)
    if (others.length > MAX_SESSIONS) {
      const at = async (k: string) => Number(((await $.store.get(k)) as { at?: number } | undefined)?.at ?? 0)
      const dated = await Promise.all(others.map(async k => ({ k, at: await at(k) })))
      dated.sort((a, b) => a.at - b.at)
      for (const { k } of dated.slice(0, dated.length - MAX_SESSIONS)) await $.store.delete(k)
    }
    await $.command.register({ name: 'q', description: 'Show or hide the open questions pane', immediate: true })
    await $.tool.register({
      name: 'ask_question',
      description:
        'Registers a question for the user in their open-questions pane and returns its id at once (does not wait for an answer). ' +
        'Call it before asking the user anything that needs their decision, then ask it in your reply by id ("Q3: ...?"). ' +
        'Answers arrive later as user messages like "Q3 (topic): answer: ...".',
      inputSchema: {
        type: 'object',
        properties: {
          topic: { type: 'string', description: 'A few words grouping the question, e.g. "backup alerts"' },
          question: { type: 'string', description: 'The question, one sentence' },
          context: { type: 'string', description: 'One or two sentences the user needs to decide' },
          options: {
            type: 'array',
            minItems: 2,
            maxItems: 4,
            items: {
              type: 'object',
              properties: { label: { type: 'string', description: 'Short answer' }, description: { type: 'string', description: 'What it means' } },
              required: ['label', 'description'],
            },
          },
          recommended: { type: 'string', description: 'The label of the option you recommend' },
        },
        required: ['topic', 'question', 'context', 'options', 'recommended'],
      },
    })
    await $.tool.register({
      name: 'close_question',
      description: 'Closes an open question: answered (the user answered in chat) or superseded (it no longer applies).',
      inputSchema: {
        type: 'object',
        properties: {
          id: { type: 'string', description: 'The id, e.g. Q3' },
          status: { type: 'string', enum: ['answered', 'superseded'] },
          answer: { type: 'string', description: "The user's answer, when answered" },
        },
        required: ['id', 'status'],
      },
    })
    return next(e)
  })

  on('session.end', async ($, e, next) => {
    if (e.reason === 'clear') await save($, () => []) // the new conversation starts with none; the old list stays stored
    return next(e)
  })

  on('prompt.compose', async ($, e, next) => {
    const composed = await next(e)
    return { ...composed, sections: [...composed.sections, { id: 'open-questions:instructions', text: INSTRUCTIONS, scope: 'session' as const }] }
  })

  on('tool.call', { tool: ASK }, async ($, e) => {
    const topic = str(e.topic)
    const question = str(e.question)
    const options = (Array.isArray(e.options) ? e.options : [])
      .map((o: unknown) => ({ label: str((o as { label?: unknown })?.label), description: str((o as { description?: unknown })?.description) }))
      .filter(o => o.label !== '')
    const recommended = str(e.recommended)
    if (!topic || !question || options.length < 2 || options.length > 4 || !options.some(o => o.label === recommended)) {
      return { deny: 'ask_question needs topic, question, 2-4 options with labels, and recommended set to one of the option labels.' }
    }
    const list = await read($, questions)
    const id = `Q${1 + Math.max(0, ...list.map(q => Number(q.id.slice(1)) || 0))}`
    await save($, l => [...l, { id, topic, question, context: str(e.context), options, recommended, status: 'open' }])
    registeredThisTurn++
    return { result: `Registered ${id}. Ask it in your reply as "${id}: ..." and carry on; the user answers in the /q pane or in chat.` }
  })

  on('tool.call', { tool: CLOSE }, async ($, e) => {
    const id = str(e.id)
    const status = e.status === 'superseded' ? 'superseded' : 'answered'
    if (!(await read($, questions)).some(q => q.id === id)) return { deny: `No question ${id}.` }
    await save($, list => list.map(q => (q.id === id ? { ...q, status, answer: str(e.answer) || q.answer, pending: undefined } : q)))
    return { result: `${id} closed as ${status}.` }
  })

  on('command.run', { command: 'q' }, async $ => {
    if ((await $.ui.panes()).some(pane => pane.id === PANE)) {
      await $.ui.close({ id: PANE })
      return { text: 'Open questions pane hidden.' }
    }
    await $.ui.open({ id: PANE, title: 'Open questions', focus: true })
    return { text: 'Open questions pane shown.' }
  })

  // The user's own message carries the decision lines (or their edit of them): those are delivered.
  on('prompt.submit', async ($, e, next) => {
    if (e.origin.kind !== 'plugin') {
      registeredThisTurn = 0
      nudged = false
      // a decision counts as sent when its line head ("Q3 (topic):") is in the message, so "what was Q3?" doesn't
      const sent = (await read($, questions)).filter(q => q.pending && e.text.includes(`${q.id} (${q.topic}):`))
      if (sent.length) await save($, list => list.map(q => (sent.some(s => s.id === q.id) ? { ...q, pending: undefined } : q)))
    }
    return next(e)
  })

  // Backstop: a question asked in prose without an id makes the model continue once to register it.
  on('classic.Stop', async ($, e, next) => {
    const result = await next(e)
    if (e.stop_hook_active || nudged || result.block) return result
    const ids = (await read($, questions)).map(q => q.id)
    const missed = questionLines(e.last_assistant_message ?? '').filter(l => !ids.some(id => mentionsId(l, id)))
    if (missed.length <= registeredThisTurn) return result
    nudged = true
    return {
      ...result,
      block:
        'open-questions: your reply asks the user these questions without an id:\n' +
        missed.map(l => `- ${l}`).join('\n') +
        '\nIf they need the user\'s decision, register each with ask_question and restate them by id in one short line each. If they are rhetorical, just stop.',
    }
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const ui = $.ui.resolve(e)
    const { Box, Button, Markdown, Text } = ui
    const Input = 'Input' in ui ? ui.Input : undefined // mobile has no Input
    const list = await read($, questions)
    const busy = await read($, explaining)
    const closed = list.filter(q => CLOSED.includes(q.status))
    const pending = list.filter(q => q.pending)

    const header = (label: string, n: number) => (
      <Text key={`h-${label}`} bold color="cyan">
        {label} ({n})
      </Text>
    )
    const block = (q: Question) => (
      <Box key={q.id} flexDirection="column" borderStyle="round" borderDimColor paddingX={1}>
        <Text>
          <Text bold color="cyan">
            {q.id}
          </Text>
          <Text color="cyan"> · {q.topic}</Text>
          {q.status === 'postponed' ? <Text color="yellow"> [postponed]</Text> : null}
        </Text>
        <Text bold>{q.question}</Text>
        {q.context ? (
          <Box paddingLeft={2}>
            <Text dimColor>{q.context}</Text>
          </Box>
        ) : null}
        <Box flexDirection="column" paddingLeft={2} marginTop={1}>
          {q.options.map((o, i) => (
            <Box key={`${q.id}-o${i}`} gap={1}>
              <Button
                key={`${q.id}:opt:${i}`}
                label={o.label === q.recommended ? `★ ${o.label}` : o.label}
                variant={o.label === q.recommended ? 'primary' : undefined}
                onPress={() => decide($, q, 'answered', o.label)}
              />
              <Text dimColor wrap="truncate">
                {o.description}
                {o.label === q.recommended ? ' (recommended)' : ''}
              </Text>
            </Box>
          ))}
          {Input && (
            <Input
              key={`${q.id}:own`}
              label="Your answer: "
              placeholder="type your own answer, Enter to use it"
              submitLabel="use"
              onSubmit={(text: string) => (text.trim() ? decide($, q, 'answered', text.trim()) : undefined)}
            />
          )}
        </Box>
        <Box marginTop={1} gap={1}>
          <Text dimColor>Actions:</Text>
          <Button key={`${q.id}:ignore`} label="Ignore" onPress={() => decide($, q, 'ignored')} />
          {q.status === 'open' && <Button key={`${q.id}:postpone`} label="Postpone" onPress={() => decide($, q, 'postponed')} />}
          <Button key={`${q.id}:explain`} label="Explain" onPress={() => explain($, q)} />
        </Box>
        {busy.includes(q.id) ? (
          <Text dimColor>Explaining…</Text>
        ) : q.explanation ? (
          <Box flexDirection="column" marginTop={1} borderStyle="single" borderDimColor paddingX={1}>
            <Text bold dimColor>
              Explanation:
            </Text>
            <Markdown text={q.explanation} />
          </Box>
        ) : null}
      </Box>
    )
    const open = list.filter(q => q.status === 'open')
    const postponed = list.filter(q => q.status === 'postponed')

    return (
      <Box flexDirection="column" gap={1}>
        {list.length === 0 && <Text dimColor>No questions yet.</Text>}
        {pending.length > 0 && (
          <Box flexDirection="column">
            {header('TO SEND', pending.length)}
            <Text dimColor>In your prompt box; press Enter there to send.</Text>
            {pending.map(q => (
              <Text key={`p-${q.id}`} wrap="truncate">
                {'  '}
                {q.pending}
              </Text>
            ))}
            <Button key="fill" label="Put in prompt" onPress={() => fillPending($)} />
          </Box>
        )}
        {open.length > 0 && (
          <Box flexDirection="column">
            {header('OPEN', open.length)}
            {open.map(block)}
          </Box>
        )}
        {postponed.length > 0 && (
          <Box flexDirection="column">
            {header('POSTPONED', postponed.length)}
            {postponed.map(block)}
          </Box>
        )}
        {/* ponytail: closed ones are one dim line each, no reopen or change; add when needed */}
        {closed.length > 0 && (
          <Box flexDirection="column">
            {header('CLOSED', closed.length)}
            {closed.map(q => (
              <Text key={`c-${q.id}`} dimColor wrap="truncate">
                {'  '}
                {q.id} {q.status}
                {q.answer ? `: ${q.answer}` : ''} · {q.question}
              </Text>
            ))}
          </Box>
        )}
      </Box>
    )
  })
}
