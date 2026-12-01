// What the companion keeps in $.state, and the summary it derives from observe.json.

export type Item = { id: string; title: string; detail?: string }

export type Alert = { num: number; text: string }

export type Summary = {
  featuresDone: number
  featuresInProgress: number
  featuresBlocked: number
  bugsOpen: number
  bugsFixed: number
  threatsOpen: number
  worstThreat: string | null
  working: Item[]
  openBugs: Item[]
  openThreats: Item[]
  insights: Item[]
  lastInsightNum: number
  alerts: Alert[]
  lastTest: 'pass' | 'fail' | null
}

declare module 'claude-code' {
  interface PluginState {
    'cyber-plug-companion': {
      summary: Shaped<Summary | null>
      lastAlert: Shaped<number>
    }
  }
}
