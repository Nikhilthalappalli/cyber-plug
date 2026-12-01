// Pure functions: observe.json text -> the companion's summary, status line and alerts.
// observe.json is written by cyber-plug's hooks; every text field in it was sanitized there
// (secrets redacted, control characters escaped) and is shown here as plain text only.

import type { Alert, Item, Summary } from '../types'

const SEVERITY = ['critical', 'high', 'medium', 'low', 'info']
const ALERT_RULES = new Set(['failing-streak'])
const MAX_ITEMS = 8

type Obj = Record<string, unknown>

const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v)
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.filter(isObj) : [])
// Control characters (terminal escape sequences among them) never reach the screen, whatever the file holds.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/g
const str = (v: unknown): string => (typeof v === 'string' ? v.replace(CONTROL, ' ') : '')
const short = (text: string, n = 120): string => (text.length > n ? `${text.slice(0, n - 1)}…` : text)

export const parse = (text: string | undefined): Obj | null => {
  if (!text) return null
  try {
    const data: unknown = JSON.parse(text)
    return isObj(data) && data.schema_version === 1 ? data : null
  } catch {
    return null
  }
}

const insightNum = (id: string): number => Number(/^I-(\d+)$/.exec(id)?.[1] ?? 0)

export const summarize = (state: Obj | null): Summary | null => {
  if (!state) return null
  const features = list(state.features)
  const bugs = list(state.bugs)
  const threats = list(state.threats)
  const insights = list(state.insights)
  const count = (items: Obj[], key: string, ...values: string[]) =>
    items.filter(i => values.includes(str(i[key]))).length

  const open = threats
    .filter(t => t.state === 'open')
    .sort((a, b) => SEVERITY.indexOf(str(a.severity)) - SEVERITY.indexOf(str(b.severity)))
  const item = (i: Obj, title: string, detail?: string): Item => ({ id: str(i.id), title: short(title), detail })

  const tests = isObj(state.activity) && isObj(state.activity.tests) ? state.activity.tests : {}
  const lastTest = tests.last_status === 'pass' || tests.last_status === 'fail' ? tests.last_status : null

  const recent = insights.slice(-5).reverse()
  const alerts: Alert[] = insights
    .filter(i => i.level === 'risk' || ALERT_RULES.has(str(i.rule)))
    .map(i => ({ num: insightNum(str(i.id)), text: short(str(i.message_untrusted), 160) }))

  return {
    featuresDone: count(features, 'status', 'done'),
    featuresInProgress: count(features, 'status', 'in_progress'),
    featuresBlocked: count(features, 'status', 'blocked'),
    bugsOpen: count(bugs, 'status', 'found', 'fixing'),
    bugsFixed: count(bugs, 'status', 'fixed'),
    threatsOpen: open.length,
    worstThreat: open.length ? str(open[0]?.severity) : null,
    working: features
      .filter(f => f.status === 'in_progress' || f.status === 'blocked')
      .slice(-MAX_ITEMS)
      .map(f => item(f, str(f.title_untrusted), f.status === 'blocked' ? 'blocked' : undefined)),
    openBugs: bugs
      .filter(b => b.status === 'found' || b.status === 'fixing')
      .slice(-MAX_ITEMS)
      .map(b => item(b, str(b.title_untrusted), str(b.severity))),
    openThreats: open.slice(0, MAX_ITEMS).map(t => ({
      id: str(t.fingerprint),
      title: short(str(t.title_untrusted)),
      detail: `${str(t.severity)}, ${str(t.file)}${typeof t.line === 'number' && t.line ? `:${t.line}` : ''}`,
    })),
    insights: recent.map(i => item(i, str(i.message_untrusted), str(i.level))),
    lastInsightNum: insights.reduce((n, i) => Math.max(n, insightNum(str(i.id))), 0),
    alerts,
    lastTest,
  }
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

export const statusText = (s: Summary): string | undefined => {
  const parts: string[] = []
  if (s.featuresInProgress || s.featuresDone) {
    parts.push(`${s.featuresDone} done, ${s.featuresInProgress} in progress`)
  }
  if (s.bugsOpen) parts.push(plural(s.bugsOpen, 'open bug'))
  if (s.threatsOpen) parts.push(`${plural(s.threatsOpen, 'threat')} (${s.worstThreat})`)
  if (s.lastTest) parts.push(s.lastTest === 'pass' ? 'tests pass' : 'tests failing')
  return parts.length ? parts.join(' | ') : undefined
}

/** Alerts newer than `seen`. The first time (seen < 0) nothing is old news yet: the backlog stays quiet. */
export const freshAlerts = (s: Summary, seen: number): Alert[] =>
  seen < 0 ? [] : s.alerts.filter(a => a.num > seen)
