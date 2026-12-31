const $ = (s) => document.querySelector(s)

const icons = {
	shield: 'M12 2 3 6v6q1 7 9 10 8-3 9-10V6z M8 12l3 3 5-6',
	upload: 'M12 16V3m-6 6 6-6 6 6M3 15v5h18v-5',
	download: 'M12 3v13m-6-6 6 6 6-6M3 16v5h18v-5',
	file: 'M5 2h9l5 5v15H5z M14 2v6h5M9 12h6m-6 4h5',
	search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',
	group: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
}

document
	.querySelectorAll('i')
	.forEach(
		(i) =>
			(i.innerHTML =
				'<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="' +
				icons[i.dataset.icon] +
				'"/></svg>'),
	)

const el = (tag, cls, value = '') => {
	const e = document.createElement(tag)
	e.className = cls
	e.textContent = value
	return e
}

const fmt = (n) => n.toLocaleString('en-US')
const entries = (n) => fmt(n) + (n === 1 ? ' entry' : ' entries')
const clock = (t) => (t == null ? '—' : new Date(t).toISOString().slice(11, 23))

let data = [],
	visible = [],
	active = '',
	bucket = -1,
	grouped = false,
	desc = true,
	worker,
	sampleText = example()
let byIP = false,
	attemptsDesc = true
let flagged = [],
	reviewing = false
let accessLog = false
const sourceAddress = (row) => row.ip ?? row.flag?.ip
const levels = ['5xx', '4xx', '3xx', '2xx', '1xx', 'ERROR', 'WARN', 'INFO', 'DEBUG', 'OTHER']

function load(file) {
	worker?.terminate()
	if (file?.size > 25 * 1024 * 1024) {
		$('#status').textContent = 'The maximum file size is 25 MB.'
		return
	}
	$('#status').textContent = 'Analyzing logs…'

	const code = `
		${parse.toString()}

		onmessage = async ({ data: { input, rules } }) => {
			try {
				const text = typeof input === 'string' ? input : await input.text()
				postMessage(parse(text, rules))
			} catch (error) {
				postMessage(error.message)
			}
		}
	`

	const url = URL.createObjectURL(new Blob([code], { type: 'text/javascript' }))
	worker = new Worker(url)
	URL.revokeObjectURL(url)
	worker.onerror = () => ($('#status').textContent = 'Could not start log analysis.')

	worker.onmessage = ({ data: result }) => {
		worker.terminate()
		if (typeof result === 'string') {
			$('#status').textContent = result
			return
		}
		data = result
		accessLog = data.every((row) => row.status)
		flagged = data.filter((r) => r.flag)
		reviewing = false
		byIP = false
		showRules(false)
		collectPaths(flagged)
		$('#allLogs small').textContent = fmt(data.length)
		$('#suspicious small').textContent = fmt(flagged.length)
		$('#status').textContent = ''
		$('h1').textContent = file?.name || 'production.log'
		$('#badge').hidden = $('#download').hidden = !!file
		$('#sample').hidden = !file
		active = $('#query').value = ''
		bucket = -1
		grouped = false
		desc = true

		const times = data.filter((r) => r.time !== null).map((r) => r.time)
		const start = times.reduce((a, b) => Math.min(a, b), Infinity),
			end = times.reduce((a, b) => Math.max(a, b), -Infinity)
		const date = (t) =>
			new Date(t).toLocaleDateString('en-US', { timeZone: 'UTC', dateStyle: 'medium' })
		$('#meta').textContent =
			(accessLog ? 'HTTP access log · ' : '') +
			entries(data.length) +
			(times.length
				? '  ·  ' +
					date(start) +
					'  ' +
					clock(start).slice(0, 8) +
					' – ' +
					(date(start) === date(end) ? '' : date(end) + ' ') +
					clock(end).slice(0, 8) +
					' UTC'
				: '  ·  file order')
		const duration = Math.max(1, end - start + 1)
		data.forEach(
			(r) =>
				(r.bin = times.length
					? r.time === null
						? -1
						: Math.floor(((r.time - start) * 120) / duration)
					: Math.floor((r.index * 120) / data.length)),
		)
		$('#ticks').replaceChildren(
			...Array.from({ length: 7 }, (_, i) =>
				el(
					'span',
					'',
					times.length
						? clock(Math.round(start + (i * duration) / 6)).slice(
								0,
								duration >= 600000 ? 5 : 8,
							)
						: fmt(Math.max(1, Math.round((data.length * i) / 6))),
				),
			),
		)
		render()
	}
	worker.postMessage({ input: file || sampleText, rules: suspiciousRules })
}

function requestCount(n) {
	const noun = reviewing ? 'attempt' : 'request'
	return fmt(n) + ' ' + noun + (n === 1 ? '' : 's')
}

function render() {
	const q = $('#query').value.toLowerCase()
	const source = reviewing ? flagged : data
	$('#allLogs').setAttribute('aria-pressed', !reviewing)
	$('#suspicious').setAttribute('aria-pressed', reviewing)
	$('#byIP').hidden = !reviewing && !accessLog
	$('#ipLabel').hidden = !reviewing && !byIP
	$('.table').classList.toggle('access', accessLog && !reviewing && !byIP)
	$('#levelLabel').textContent = accessLog ? 'Status' : 'Level'
	$('#byIP').setAttribute('aria-pressed', byIP)
	$('.table').classList.toggle('requests', reviewing || byIP)
	$('.table').classList.toggle('byIP', byIP)
	$('#levelLabel').hidden = byIP
	$('#serviceLabel').textContent = byIP
		? 'Targets'
		: reviewing
			? 'Reason'
			: accessLog
				? 'Source IP'
				: 'Service'
	$('#messageLabel').textContent = byIP
		? 'Latest request'
		: reviewing || accessLog
			? 'Request'
			: 'Message'

	const matches = source.filter(
		(r) =>
			!q ||
			r.raw.toLowerCase().includes(q) ||
			sourceAddress(r)?.includes(q) ||
			r.flag?.reason.toLowerCase().includes(q),
	)
	const bins = Array.from({ length: 120 }, () => ({ total: 0 }))
	const scoped = matches.filter((r) => bucket < 0 || r.bin === bucket)
	const counts = {}
	for (const r of scoped) counts[r.level] = (counts[r.level] || 0) + 1
	for (const r of matches) {
		if (r.bin < 0 || (active && r.level !== active)) continue
		const b = bins[r.bin]
		b.total++
		b[r.level] = (b[r.level] || 0) + 1
		b.first ??= r
	}

	const max = Math.max(4, Math.ceil(Math.max(...bins.map((b) => b.total)) / 4) * 4)
	$('#axis').replaceChildren(...[4, 3, 2, 1, 0].map((i) => el('span', '', fmt((i * max) / 4))))
	$('#chart').replaceChildren(
		...bins.map((b, i) => {
			const bar = el('button', bucket >= 0 && bucket !== i ? 'dim' : '')
			bar.disabled = !b.total
			bar.title =
				(b.first ? clock(b.first.time) + ' · ' : '') +
				entries(b.total) +
				(accessLog
					? ' · 4xx ' + (b['4xx'] || 0) + ' · 5xx ' + (b['5xx'] || 0)
					: ' · ERROR ' + (b.ERROR || 0))
			bar.setAttribute('aria-label', bar.title)

			for (const l of levels)
				if (b[l]) {
					const part = el('div', l)
					part.style.height = (b[l] * 100) / max + '%'
					bar.append(part)
				}
			bar.onclick = () => {
				bucket = bucket === i ? -1 : i
				render()
			}
			return bar
		}),
	)

	$('#resetTime').hidden = bucket < 0
	const types = levels.filter((l) => counts[l] || active === l)
	$('#legend').replaceChildren(...types.map((l) => el('span', l, l)))
	$('#filters').replaceChildren(
		...['', ...types].map((l) => {
			const button = el('button', l, l || 'All')
			button.append(el('small', '', fmt(l ? counts[l] || 0 : scoped.length)))
			button.setAttribute('aria-pressed', active === l)
			button.onclick = () => {
				active = active === l ? '' : l
				render()
			}
			return button
		}),
	)

	visible = scoped.filter((r) => !active || r.level === active)
	visible.sort(
		(a, b) =>
			(byIP || desc ? -1 : 1) *
			((a.time ?? -Infinity) - (b.time ?? -Infinity) || a.index - b.index),
	)
	const total = visible.length

	if (grouped || byIP) {
		const groups = new Map()
		for (const r of visible) {
			const key = byIP
				? (sourceAddress(r) ?? r.index)
				: JSON.stringify([
						r.service,
						r.status ?? r.level,
						reviewing ? r.flag.request : r.message,
						reviewing ? r.flag.ip : null,
					])
			if (!groups.has(key)) groups.set(key, { ...r, items: [] })
			groups.get(key).items.push(r)
		}
		visible = [...groups.values()]
		if (byIP) {
			for (const row of visible)
				row.targets = new Set(
					row.items.map((item) => item.target ?? item.flag?.original ?? item.message),
				).size
			visible.sort((a, b) => (attemptsDesc ? -1 : 1) * (a.items.length - b.items.length))
		}
	}

	$('#group').setAttribute('aria-pressed', grouped)
	$('#sort').textContent = byIP
		? (reviewing ? 'Attempts ' : 'Requests ') + (attemptsDesc ? '↓' : '↑')
		: 'Time ' + (desc ? '↓' : '↑')
	$('#count').textContent =
		(grouped ? fmt(visible.length) + (visible.length === 1 ? ' group · ' : ' groups · ') : '') +
		fmt(total) +
		' of ' +
		entries(source.length)
	if (byIP) {
		const unknown = visible.filter((r) => !sourceAddress(r)).length
		const known = visible.length - unknown
		$('#count').textContent =
			fmt(known) +
			(known === 1 ? ' IP' : ' IPs') +
			' · ' +
			requestCount(total) +
			(unknown ? ' · ' + fmt(unknown) + ' without IP' : '')
	}
	$('footer span:last-child').textContent = byIP
		? 'Click an IP to see its requests'
		: 'Click an entry to see surrounding logs'

	$('#scroll').scrollTop = 0
	$('#rows').style.height = visible.length * 44 + 'px'
	draw()
}

function draw() {
	const box = $('#scroll'),
		start = Math.max(0, Math.floor(box.scrollTop / 44) - 4)
	const rows = visible.slice(start, start + Math.ceil(box.clientHeight / 44) + 9).map((r, i) => {
		const row = el('button', 'grid entry')
		if (r.status) row.title = (r.ip || 'Unknown') + ' · ' + r.status + ' · ' + r.message
		row.style.top = (start + i) * 44 + 'px'
		const message = reviewing ? r.flag.request : byIP ? r.message + ' · ' + r.status : r.message
		if (byIP) row.append(el('span', 'attempts', fmt(r.items.length)))
		else row.append(el('time', '', clock(r.time)), el('b', r.level, r.status ?? r.level))
		if (reviewing || byIP) row.append(el('span', 'ip', sourceAddress(r) || 'Unknown'))
		const summary = byIP ? fmt(r.targets) : reviewing ? r.flag.reason : r.service
		const msg = el('span', 'msg', (grouped ? '×' + r.items.length + '  ' : '') + message)
		row.append(el('span', 'service', summary), msg, el('span', 'arrow', '›'))
		if (reviewing) {
			row.classList.add('flagged')
			row.title = (sourceAddress(r) || 'Unknown') + ' · ' + r.flag.reason + ' · ' + message
			msg.dataset.reason = r.flag.reason
		}
		row.onclick = () => details(r)
		return row
	})
	$('#rows').replaceChildren(
		...(visible.length
			? rows
			: [
					el(
						'p',
						'',
						reviewing && !flagged.length
							? 'No suspicious requests detected by the current rules.'
							: 'No matching entries',
					),
				]),
	)
}

function details(r) {
	const ipGroup = byIP && r.items
	$('dialog h2').textContent = ipGroup
		? (sourceAddress(r) || 'Unknown IP') + ' · ' + requestCount(r.items.length)
		: 'Entry details'
	$('#reason').hidden = !r.flag
	$('#reason').textContent = r.flag
		? r.flag.reason +
			' · This request matched a rule. Check the response before assuming data was exposed.'
		: ''
	$('#httpDetails').hidden = !r.status
	if (r.status) {
		$('#httpDetails').textContent = [
			r.time === null ? null : new Date(r.time).toISOString(),
			r.ip,
			r.host,
			'HTTP ' + r.status,
			r.bytes === null ? null : fmt(r.bytes) + ' bytes',
		]
			.filter(Boolean)
			.join(' · ')
	}
	$('pre').textContent = r.raw
	$('h3').textContent = r.items ? 'Occurrences (up to 100)' : 'Surrounding entries'
	$('#context').replaceChildren(
		...(r.items?.slice(0, 100) || data.slice(Math.max(0, r.index - 3), r.index + 4)).map(
			(x) => {
				const line = el('button', x.index === r.index ? 'selected' : '', x.raw)
				line.onclick = () => details(x)
				return line
			},
		),
	)
	$('dialog').showModal()
}

function switchView(next) {
	if (reviewing === next && $('#rules').hidden) return
	showRules(false)
	reviewing = next
	byIP = grouped = false
	active = $('#query').value = ''
	bucket = -1
	render()
}

$('#allLogs').onclick = () => switchView(false)
$('#suspicious').onclick = () => switchView(true)
$('#cloud').onclick = () => showRules(true)

$('#plan').onchange = updateDurations
$('#mode').onchange =
	$('#wide').onchange =
	$('#hostname').oninput =
	$('#duration').onchange =
		buildRule
updateDurations()

$('#scroll').onscroll = draw
window.onresize = draw
$('#resetTime').onclick = () => {
	bucket = -1
	render()
}
$('#group').onclick = () => {
	byIP = false
	grouped = !grouped
	render()
}
$('#byIP').onclick = () => {
	grouped = false
	byIP = !byIP
	attemptsDesc = true
	render()
}
$('#sort').onclick = () => {
	if (byIP) attemptsDesc = !attemptsDesc
	else desc = !desc
	render()
}
$('#close').onclick = () => $('dialog').close()
$('#query').oninput = render

document.onkeydown = (e) => {
	if (
		$('#rules').hidden &&
		e.key === '/' &&
		!$('dialog[open]') &&
		document.activeElement !== $('#query')
	) {
		e.preventDefault()
		$('#query').focus()
	}
}

$('#open').onclick = $('#drop').onclick = () => $('#file').click()
$('#file').onchange = (e) => {
	if (e.target.files.length) load(e.target.files[0])
	e.target.value = ''
}
$('#sample').onclick = () => load()
$('#download').onclick = () => {
	const a = el('a', '')
	a.href = URL.createObjectURL(new Blob([sampleText]))
	a.download = 'production.log'
	a.click()
	setTimeout(() => URL.revokeObjectURL(a.href), 1000)
}

document.ondragover = (e) => {
	e.preventDefault()
	$('#overlay').hidden = false
}
document.ondragleave = (e) => {
	if (!e.relatedTarget) $('#overlay').hidden = true
}
document.ondrop = (e) => {
	e.preventDefault()
	$('#overlay').hidden = true
	if (e.dataTransfer.files.length) load(e.dataTransfer.files[0])
}

load()

function updateCommands() {
	const path = $('#serverType').value
	$('#scp').textContent = 'scp user@example.com:' + path + ' ./access.log'
	$('#tail').textContent =
		"ssh user@example.com 'tail -n 10000 " + path + "' > ./access-recent.log"
	$('#localCopy').textContent =
		'(umask 077 && set -C && sudo cat ' + path + ' > ~/logscope-access.log)'
	for (const button of document.querySelectorAll('.command button')) button.textContent = 'Copy'
}

$('#getLog').onclick = () => {
	updateCommands()
	$('#logHelp').showModal()
}
$('#serverType').onchange = updateCommands

for (const button of document.querySelectorAll('.command button')) {
	const code = button.previousElementSibling
	button.setAttribute(
		'aria-label',
		'Copy command: ' + button.parentElement.previousElementSibling.textContent.split('.')[0],
	)
	button.onclick = async () => {
		try {
			await navigator.clipboard.writeText(code.textContent)
			button.textContent = 'Copied'
		} catch {
			window.getSelection().selectAllChildren(code)
			button.textContent = 'Ctrl/Cmd+C'
		}
	}
}
