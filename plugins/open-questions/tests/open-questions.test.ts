import { expect, test } from 'claude-code/testing'
import type { On, RenderElement, RenderPropsOf } from 'claude-code'

const SESSION = 'S1'
const ASK = 'mcp__open-questions__ask_question' as const
const CLOSE = 'mcp__open-questions__close_question' as const
const PANE_PROPS = { title: 'Open questions', isFocused: true, bodyColumns: 80, placement: 'dock' } as unknown as RenderPropsOf['Pane']

const q = (topic: string) => ({
  tool: ASK,
  topic,
  question: `Which way for ${topic}?`,
  context: 'Matters for the rollout.',
  options: [
    { label: 'A', description: 'the safe way' },
    { label: 'B', description: 'the fast way' },
  ],
  recommended: 'A',
})

/** The world beneath the plugin: session id, store, status line, prompt box, fork. */
function engine(on: On, stored: Record<string, unknown> = {}) {
  const seen = { status: undefined as string | undefined, box: '', fork: 'It decides X.', paneUp: false }
  // the store in `stored` itself, so a test can look at what is left
  on('store.get', ($, e) => ({ value: stored[e.key] }))
  on('store.set', ($, e) => ((stored[e.key] = e.value), { value: undefined }))
  on('store.delete', ($, e) => (delete stored[e.key], { value: undefined }))
  on('store.keys', () => ({ value: Object.keys(stored) }))
  on('session.id', () => ({ value: SESSION }))
  on('ui.status', ($, e) => ((seen.status = e.text), { value: undefined }))
  on('ui.toast', () => ({ value: undefined }))
  on('ui.panes', () => ({ value: (seen.paneUp ? [{ id: 'open-questions' }] : []) as never }))
  on('ui.close', () => ((seen.paneUp = false), { value: undefined }))
  on('prompt.read', () => ({ value: { text: seen.box, cursor: seen.box.length } }))
  on('prompt.fill', ($, e) => ((seen.box += e.text), { isFilled: true }))
  on('model.fork', () => ({ value: { isAnswered: true as const, text: seen.fork, usage: { input_tokens: 1, output_tokens: 1, cache_creation_input_tokens: 0, cache_read_input_tokens: 0 } } }))
  on('ui.render', ($, e) => h($.ui.resolve(e).Box, {}) as RenderElement)
  on('session.start', ($, e) => ({ cwd: e.cwd }))
  on('command.register', ($, e) => ({ value: { command: e.name } }))
  on('tool.register', ($, e) => ({ value: { tool: `mcp__open-questions__${e.name}` } }))
  on('prompt.submit', ($, e) => ({ text: e.text }))
  return seen
}

test('ask registers stable ids, rejects bad input, saves and counts', async ($, on) => {
  const seen = engine(on)
  seen.paneUp = true
  const r1 = await $.tool.call(q('db'))
  expect(String(r1.result)).toContain('Q1')
  const bad = await $.tool.call({ ...q('db'), recommended: 'Z' })
  expect(bad.deny !== undefined || bad.isError === true).toBe(true)
  await $.tool.call(q('ci'))
  expect(seen.status).toBe('? 2 open questions')
  await $.tool.call({ tool: CLOSE, id: 'Q1', status: 'superseded' })
  expect(seen.status).toBe('? 1 open question')
  const r3 = await $.tool.call(q('docs'))
  expect(String(r3.result)).toContain('Q3') // never reused
  await $.tool.call({ tool: CLOSE, id: 'Q2', status: 'answered' })
  expect(seen.paneUp).toBe(true)
  await $.tool.call({ tool: CLOSE, id: 'Q3', status: 'answered' })
  expect(seen.status).toBe(undefined)
  expect(seen.paneUp).toBe(false) // all answered: the pane closes itself
})

test('session.start restores the list saved under the session id', async ($, on) => {
  const saved = [{ id: 'Q7', topic: 't', question: 'x?', context: '', options: [], recommended: 'A', status: 'open' }]
  const seen = engine(on, { [SESSION]: saved })
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
  expect(seen.status).toBe('? 1 open question')
  const r = await $.tool.call(q('next'))
  expect(String(r.result)).toContain('Q8')
})

test('pane: option, own answer, ignore and postpone go to the prompt box; sending clears them', async ($, on) => {
  const seen = engine(on)
  for (const t of ['db', 'ci', 'docs', 'ops']) await $.tool.call(q(t))
  const ui = await $.ui.mount({ plugin: 'open-questions', surface: 'terminal', component: 'Pane', props: PANE_PROPS, requestId: 'open-questions' })
  expect(await ui.find({ type: 'Button', text: '★ A' })).toBeDefined()
  expect((await ui.find({ key: 'Q1:own' }))?.props).toMatchObject({ label: 'Your answer: ', submitLabel: 'use' })
  expect(await ui.find({ type: 'Text', text: 'OPEN (4)' })).toBeDefined()

  await ui.press({ key: 'Q1:opt:1' })
  await ui.input({ key: 'Q2:own', text: '3000 rows' })
  await ui.press({ key: 'Q3:ignore' })
  await ui.press({ key: 'Q4:postpone' })
  expect(seen.box).toBe(
    'Q1 (db): answer: B\nQ2 (ci): answer: 3000 rows\nQ3 (docs): ignored, not relevant, take no action\nQ4 (ops): postponed, don\'t act on it yet',
  )
  expect(seen.status).toBe('4 to send')
  for (const h of ['TO SEND (4)', 'POSTPONED (1)', 'CLOSED (3)']) expect(await ui.find({ type: 'Text', text: h })).toBeDefined()
  // a refill adds nothing that is already in the box
  await ui.press({ key: 'fill' })
  expect(seen.box.split('\n').length).toBe(4)
  // postponed stays in the pane with options, without Postpone
  expect(await ui.find({ key: 'Q4:opt:0' })).toBeDefined()
  expect(await ui.find({ key: 'Q4:postpone' })).toBe(undefined)

  // asking about a question by id doesn't count as sending its decision
  await $.prompt.submit({ text: 'what was Q1 about?', wait: false, origin: { kind: 'composer' } })
  expect(seen.status).toBe('4 to send')
  await $.prompt.submit({ text: seen.box, wait: false, origin: { kind: 'composer' } })
  expect(seen.status).toBe(undefined)
  await ui.unmount()
})

test('explain shows the fork answer in the pane', async ($, on) => {
  engine(on)
  await $.tool.call(q('db'))
  const ui = await $.ui.mount({ plugin: 'open-questions', surface: 'terminal', component: 'Pane', props: PANE_PROPS, requestId: 'open-questions' })
  await ui.press({ key: 'Q1:explain' })
  expect(await ui.find({ type: 'Markdown', text: 'It decides X.' })).toBeDefined()
  expect(await ui.find({ type: 'Text', text: 'Explanation:' })).toBeDefined()
  await ui.unmount()
})

test('pane draws on desktop and mobile (no Input there)', async ($, on) => {
  engine(on)
  await $.tool.call(q('db'))
  for (const surface of ['desktop', 'mobile'] as const) {
    const ui = await $.ui.mount({ plugin: 'open-questions', surface, component: 'Pane', props: PANE_PROPS, requestId: 'open-questions' })
    expect(await ui.find({ key: 'Q1:ignore' })).toBeDefined()
    await ui.unmount()
  }
})

test('Stop backstop: unregistered prose questions make the model continue once', async ($, on) => {
  engine(on)
  on('classic.Stop', () => ({}))
  const msg = [
    'Done. Q1: shall we ship?',
    '```',
    'is this code?',
    '```',
    '> quoted?',
    'Run `which foo?` first.',
    'Should I also drop the old table?',
  ].join('\n')
  await $.tool.call(q('db')) // Q1 exists
  await $.prompt.submit({ text: 'go', wait: false, origin: { kind: 'composer' } }) // new turn: nothing registered in it
  const first = await $.classic.Stop({ stop_hook_active: false, last_assistant_message: msg })
  expect(first.block).toContain('Should I also drop the old table?')
  expect(first.block?.includes('is this code?')).toBe(false)
  expect(first.block?.includes('shall we ship')).toBe(false)
  // the continuation, and any further stop this turn, passes
  expect((await $.classic.Stop({ stop_hook_active: true, last_assistant_message: msg })).block).toBe(undefined)
  expect((await $.classic.Stop({ stop_hook_active: false, last_assistant_message: msg })).block).toBe(undefined)
  // next turn: a question registered this turn covers one unlabelled line
  await $.prompt.submit({ text: 'again', wait: false, origin: { kind: 'composer' } })
  await $.tool.call(q('ops'))
  expect((await $.classic.Stop({ stop_hook_active: false, last_assistant_message: msg })).block).toBe(undefined)
})

test('session.start keeps only the most recently saved lists', async ($, on) => {
  const stored: Record<string, unknown> = { old: [] } // 0.1.0 bare-array entry, no timestamp: oldest
  for (let i = 0; i < 201; i++) stored[`s${i}`] = { at: 1000 + i, list: [] }
  engine(on, stored)
  await $.session.start({ cwd: '/', surface: 'terminal', isInteractive: true })
  expect(Object.keys(stored).length).toBe(200)
  expect('old' in stored || 's0' in stored).toBe(false)
  expect('s200' in stored).toBe(true)
})
