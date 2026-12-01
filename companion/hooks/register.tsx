import { atom, read, update } from 'claude-code'
import type { EngineInterface, Register } from 'claude-code'

import type { Summary } from '../types'
import { freshAlerts, parse, statusText, summarize } from './summary'

const PANE = 'progress'
const STATE_FILE = '.cyberplug/observe/observe.json'
const POLL_MS = 2000
const MAX_TOASTS = 3

// Bump a shape tag when that value's fields change: it declines what an older version stored.
const summary = atom({ plugin: 'cyber-plug-companion', key: 'summary' } as const, null, { shape: 'summary-1' })
// -1 until the first read, so a session doesn't open with a burst of old alerts.
const lastAlert = atom({ plugin: 'cyber-plug-companion', key: 'lastAlert' } as const, -1, { shape: 'last-alert-1' })

// Module variables start over on a reload; that only means one extra read.
let lastMtime = -1

/** Re-read observe.json when it changed; update the summary, the status line, and toast new alerts. */
async function refresh($: EngineInterface): Promise<void> {
  const path = `${(await $.session.root()).replace(/[\\/]+$/, '')}/${STATE_FILE}`
  const stat = await $.fs.stat(path).catch(() => undefined)
  if (!stat || stat.kind !== 'file' || stat.mtimeMs === lastMtime) return
  lastMtime = stat.mtimeMs
  const s: Summary | null = summarize(parse(await $.fs.read(path).catch(() => undefined)))
  if (!s) return
  await update($, summary, () => s)
  $.ui.status(statusText(s))
  const seen = await read($, lastAlert)
  for (const alert of freshAlerts(s, seen).slice(-MAX_TOASTS)) {
    $.ui.toast(alert.text, { timeoutMs: 8000 })
  }
  await update($, lastAlert, () => s.lastInsightNum)
}

export const register: Register = on => {
  on('session.start', async ($, e, next) => {
    const started = await next(e)
    await $.command.register({
      name: 'progress',
      description: "Show this project's progress (features, bugs, threats, insights) in a side pane",
    })
    await refresh($).catch(() => undefined)
    try {
      $.clock.every(POLL_MS, () => {
        void refresh($).catch(() => undefined)
      })
    } catch {
      // no timer here: /progress still refreshes on demand
    }

    return started
  })

  on('command.run', { command: 'progress' }, async $ => {
    await refresh($).catch(() => undefined)
    const { isPlaced } = await $.ui.open({ id: PANE, title: 'Progress' })

    return {
      text: isPlaced
        ? 'Progress pane opened.'
        : 'The progress pane opens when the window is wide enough. Run /cyber-plug:observe for the full dashboard.',
    }
  })

  on('ui.render', { component: 'Pane', requestId: PANE }, async ($, e) => {
    const { Box, Text } = $.ui.resolve(e)
    const s = await read($, summary)

    if (!s) {
      return (
        <Box flexDirection="column">
          <Text dimColor>Nothing recorded for this project yet.</Text>
          <Text dimColor>Progress appears here as Claude works.</Text>
        </Box>
      )
    }

    const section = (title: string, rows: { id: string; title: string; detail?: string }[], empty: string) => (
      <Box flexDirection="column" marginBottom={1}>
        <Text bold>{title}</Text>
        {rows.length === 0 && <Text dimColor>{empty}</Text>}
        {rows.map(r => (
          <Text wrap="truncate-end">
            {r.id.startsWith('I-') ? '' : `${r.id.length > 8 ? '' : `${r.id}  `}`}
            {r.title}
            {r.detail ? ` (${r.detail})` : ''}
          </Text>
        ))}
      </Box>
    )

    return (
      <Box flexDirection="column">
        <Box marginBottom={1}>
          <Text dimColor>
            {s.featuresDone} done, {s.featuresInProgress} in progress, {s.bugsOpen} open{' '}
            {s.bugsOpen === 1 ? 'bug' : 'bugs'}, {s.bugsFixed} fixed
          </Text>
        </Box>
        {section('Working on', s.working, 'Nothing in progress.')}
        {section('Open bugs', s.openBugs, 'No open bugs.')}
        <Box flexDirection="column" marginBottom={1}>
          <Text bold color={s.threatsOpen ? 'error' : 'success'}>
            {s.threatsOpen ? `Security: ${s.threatsOpen} open (worst ${s.worstThreat})` : 'Security: no open threats'}
          </Text>
          {s.openThreats.slice(0, 3).map(t => (
            <Text wrap="truncate-end">
              {t.title} ({t.detail})
            </Text>
          ))}
        </Box>
        {section('Latest insights', s.insights, 'No insights yet.')}
        <Text dimColor>Full dashboard: /cyber-plug:observe --live</Text>
      </Box>
    )
  })
}
