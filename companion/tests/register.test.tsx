import type { CommandRunInput, On } from 'claude-code'
import { expect, test } from 'claude-code/testing'

const RUN: CommandRunInput = {
  command: 'progress',
  args: '',
  origin: { kind: 'composer' },
  presentation: { isFullscreen: false, columns: 120 },
}

const PANE = {
  plugin: 'cyber-plug-companion',
  component: 'Pane',
  requestId: 'progress',
  props: {
    title: 'Progress',
    isFocused: false,
    bodyColumns: 60,
    placement: 'dock',
    scroll: { offset: 0, bodyRows: 30 },
    view: {},
  },
} as const

const SURFACES = ['terminal', 'desktop', 'vscode', 'mobile'] as const

// A trimmed observe.json, as cyber-plug's hooks write it.
const state = (insights: { id: string; level: string; rule: string; message_untrusted: string }[]) =>
  JSON.stringify({
    schema_version: 1,
    features: [
      { id: 'F-1', title_untrusted: 'Password reset', status: 'done' },
      { id: 'F-2', title_untrusted: 'Reset email', status: 'in_progress' },
    ],
    bugs: [{ id: 'B-1', title_untrusted: 'Token never expires', status: 'found', severity: 'high' }],
    threats: [
      { fingerprint: 'aaaa', title_untrusted: 'MD5 for tokens', state: 'open', severity: 'medium', file: 'app/auth.py', line: 60 },
      { fingerprint: 'bbbb', title_untrusted: 'SQL formatting', state: 'open', severity: 'high', file: 'app/db.py', line: 4 },
      { fingerprint: 'cccc', title_untrusted: 'Fixed one', state: 'fixed', severity: 'critical', file: 'x.py', line: 1 },
    ],
    insights,
    activity: { tests: { last_status: 'fail' } },
  })

const OLD = { id: 'I-1', level: 'risk', rule: 'guard-hit', message_untrusted: 'Old risk from yesterday' }
const NEW = { id: 'I-2', level: 'risk', rule: 'threat-opened', message_untrusted: 'New high threat in app/db.py' }
const QUIET = { id: 'I-3', level: 'info', rule: 'untested-change', message_untrusted: 'Tests not run' }

/** Engine stand-ins: a project whose observe.json the test can rewrite, and records of what the mod showed. */
function engine(on: On, file: { text: string; mtime: number }) {
  const shown = { status: [] as (string | undefined)[], toasts: [] as string[] }
  on('session.root', () => ({ value: 'D:\\work\\demo' }))
  on('fs.stat', (_, e) => {
    expect(e.path).toMatch(/[\\/]\.cyberplug[\\/]observe[\\/]observe\.json$/)
    return { value: { kind: 'file', size: file.text.length, mtimeMs: file.mtime, isLink: false } }
  })
  on('fs.read', () => ({ value: file.text }))
  on('command.register', () => ({ value: { command: 'progress' } }))
  on('ui.open', () => ({ value: { isPlaced: true } }))
  on('ui.status', (_, e) => {
    shown.status.push(e.text)
    return { value: undefined }
  })
  on('ui.toast', (_, e) => {
    shown.toasts.push(e.text)
    return { value: undefined }
  })
  on('session.start', (_, e) => ({ cwd: e.cwd }))
  return shown
}

test('status line summarises the project, and old alerts stay quiet at start', async ($, on) => {
  const file = { text: state([OLD]), mtime: 1 }
  const shown = engine(on, file)
  await $.session.start({ cwd: 'D:\\work\\demo', surface: 'terminal', isInteractive: true })

  expect(shown.status.at(-1)).toBe('1 done, 1 in progress | 1 open bug | 2 threats (high) | tests failing')
  expect(shown.toasts).toEqual([])
})

test('a new risk is toasted once; info insights are not', async ($, on) => {
  const file = { text: state([OLD]), mtime: 1 }
  const shown = engine(on, file)
  await $.session.start({ cwd: 'D:\\work\\demo', surface: 'terminal', isInteractive: true })

  Object.assign(file, { text: state([OLD, NEW, QUIET]), mtime: 2 })
  await $.command.run(RUN) // refreshes, as the timer would
  await $.command.run(RUN) // same file: nothing new
  expect(shown.toasts).toEqual(['New high threat in app/db.py'])
})

test('the pane shows work, bugs and threats on every surface', async ($, on) => {
  engine(on, { text: state([OLD, NEW]), mtime: 1 })
  await $.session.start({ cwd: 'D:\\work\\demo', surface: 'desktop', isInteractive: true })

  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...PANE, surface })
    expect(await ui.find({ type: 'Text', text: /F-2 {2}Reset email/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /B-1 {2}Token never expires \(high\)/ })).toBeDefined()
    expect((await ui.find({ type: 'Text', text: /^Security:/ }))?.text).toBe('Security: 2 open (worst high)')
    expect(await ui.find({ type: 'Text', text: /SQL formatting \(high, app\/db\.py:4\)/ })).toBeDefined()
    expect(await ui.find({ type: 'Text', text: /Fixed one/ })).toBeUndefined()
    await ui.unmount()
  }
})

test('nothing recorded yet', async ($, on) => {
  on('session.root', () => ({ value: '/p' }))
  on('fs.stat', () => {
    throw new Error('stat failed: ENOENT')
  })
  for (const surface of SURFACES) {
    const ui = await $.ui.mount({ ...PANE, surface })
    expect((await ui.find({ type: 'Text' }))?.text).toBe('Nothing recorded for this project yet.')
    await ui.unmount()
  }
})

test('a file from another schema version or a broken file is ignored', async ($, on) => {
  const file = { text: '{"schema_version": 2}', mtime: 1 }
  const shown = engine(on, file)
  await $.session.start({ cwd: '/p', surface: 'terminal', isInteractive: true })
  Object.assign(file, { text: '{not json', mtime: 2 })
  await $.command.run(RUN)
  expect(shown.status).toEqual([])
})

test('control characters in the file never reach the screen', async ($, on) => {
  const doc = JSON.parse(state([]))
  doc.features[1].title_untrusted = 'Reset\u001b[2J\u001b]0;pwned\u0007 email' // valid JSON, real escape codes once parsed
  const shown = engine(on, { text: JSON.stringify(doc), mtime: 1 })
  await $.session.start({ cwd: '/p', surface: 'terminal', isInteractive: true })
  const ui = await $.ui.mount({ ...PANE, surface: 'terminal' })
  const row = await ui.find({ type: 'Text', text: /F-2/ })
  expect(row).toBeDefined()
  expect(row?.text).toContain('pwned')
  expect(row?.text).not.toMatch(/[\u0000-\u001f\u007f-\u009f]/)
  expect(shown.status.length).toBe(1)
  await ui.unmount()
})
