export type OpenQuestionsStatus = 'open' | 'answered' | 'ignored' | 'postponed' | 'superseded'

export type OpenQuestionsOption = { label: string; description: string }

export type OpenQuestionsQuestion = {
  id: string // Q1, Q2, ... per session, never reused
  topic: string
  question: string
  context: string
  options: OpenQuestionsOption[]
  recommended: string // an option's label
  status: OpenQuestionsStatus
  answer?: string
  pending?: string // decision line made in the pane, not yet sent to the model
  explanation?: string
}

declare module 'claude-code' {
  interface PluginState {
    'open-questions': { questions: OpenQuestionsQuestion[]; explaining: string[] }
  }
}
