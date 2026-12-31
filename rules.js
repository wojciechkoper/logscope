let paths = [],
	page = 0,
	selected = new Set()
const pageSize = 40

function showRules(open) {
	$('#rules').hidden = !open
	$('#logs').hidden = open
	$('#cloud').setAttribute('aria-pressed', open)
	if (open) {
		$('#allLogs').setAttribute('aria-pressed', false)
		$('#suspicious').setAttribute('aria-pressed', false)
		drawPaths()
	}
}

function collectPaths(rows) {
	const files = new Map()
	selected.clear()
	page = 0
	for (const { flag } of rows) {
		const value = flag.rulePath || flag.original
		if (!files.has(value))
			files.set(value, { value, reason: flag.reason, allowed: !!flag.rulePath, hits: 0 })
		files.get(value).hits++
		if (flag.rulePath && flag.reason !== 'Source map') selected.add(value)
	}
	paths = [...files.values()].sort((a, b) => b.hits - a.hits)
	$('#wide').checked = false
	$('#hostname').value = ''
	buildRule()
}

function drawPaths() {
	const nodes = paths.slice(page * pageSize, (page + 1) * pageSize).map((item) => {
		const row = el('label', 'path')
		const box = el('input', '')
		box.type = 'checkbox'
		box.disabled = !item.allowed
		box.checked = selected.has(item.value)
		box.onchange = () => {
			if (box.checked) selected.add(item.value)
			else selected.delete(item.value)
			buildRule()
		}
		const label = el('span', '', item.value)
		label.append(el('small', '', item.reason + (item.allowed ? '' : ' · Manual review')))
		row.append(box, label, el('small', '', '×' + fmt(item.hits)))
		return row
	})
	$('#paths').replaceChildren(...nodes)
	$('#pager').hidden = paths.length <= pageSize
	$('#page').textContent = page + 1 + ' / ' + Math.ceil(paths.length / pageSize)
	$('#previous').disabled = page === 0
	$('#next').disabled = (page + 1) * pageSize >= paths.length
	$('#previous').onclick = () => {
		page--
		drawPaths()
	}
	$('#next').onclick = () => {
		page++
		drawPaths()
	}
	$('#togglePaths').onclick = () => {
		if (selected.size) selected.clear()
		else
			paths.forEach((item) => {
				if (item.allowed) selected.add(item.value)
			})
		drawPaths()
	}
	buildRule()
}

function updateDurations() {
	const plan = $('#plan').value
	const options = ['10 seconds', '1 minute', '10 minutes', '1 hour', '1 day']
	$('#duration').replaceChildren(
		...options
			.slice(0, plan === 'Free' ? 1 : plan === 'Pro' ? 4 : 5)
			.map((s) => new Option(s, s)),
	)
	$('#duration').value = plan === 'Free' ? '10 seconds' : '10 minutes'
	buildRule()
}

function output(title, expression) {
	const area = el('textarea', '')
	area.readOnly = true
	area.value = expression
	area.setAttribute('aria-label', title)
	const copy = el('button', 'primary', 'Copy expression')
	copy.onclick = async () => {
		try {
			await navigator.clipboard.writeText(expression)
			copy.textContent = 'Copied'
		} catch {
			area.focus()
			area.select()
			copy.textContent = 'Selected · Ctrl/Cmd+C'
		}
	}
	const header = el('div', 'flex')
	header.append(el('strong', '', title), copy)
	$('#outputs').append(header, area)
}

function buildRule() {
	const plan = $('#plan').value
	const rate = $('#mode').value === 'rate'
	const canExtend = rate && ['Business', 'Enterprise'].includes(plan)
	const wide = canExtend && $('#wide').checked
	const useHost = wide || plan !== 'Free' || !rate
	$('#hostLabel').hidden = !useHost
	$('#wideLabel').hidden = !canExtend
	$('#durationLabel').hidden = !rate
	const host = useHost ? $('#hostname').value.trim().toLowerCase() : ''
	const scope = host ? 'http.host eq "' + host + '"' : ''
	const files =
		'http.request.uri.path in {' + [...selected].map((path) => '"' + path + '"').join(' ') + '}'
	const condition = scope ? '(' + scope + ' and ' + files + ')' : '(' + files + ')'
	$('#selection').textContent = paths.length
		? fmt(selected.size) + ' selected · ' + fmt(paths.length) + ' unique targets'
		: 'No suspicious requests in this file.'
	$('#togglePaths').textContent = selected.size ? 'Clear all' : 'Select all'
	$('#togglePaths').disabled = !paths.some((item) => item.allowed)
	$('#hostLabel').firstChild.textContent = wide ? 'Hostname (required)' : 'Hostname (optional)'
	$('#scope').textContent =
		(rate
			? 'The first request can reach the server. More than 1 matching request in 10 seconds triggers a ' +
				(wide ? 'host-wide' : 'selected-path') +
				' block for that IP. Shared IPs may affect multiple visitors.'
			: 'Block every request to these paths, including the first, until you disable the rule.') +
		(host ? ' Scope: ' + host + '.' : ' Scope: all proxied hostnames in this zone.') +
		' Paths are exact and case-sensitive. Query strings are ignored.'
	const steps = [
		'Select your domain in Cloudflare. Open Security → Security rules → Create rule → ' +
			(rate ? 'Rate limiting rules.' : 'Custom rules.'),
		'Name the rule “Logscope – sensitive files”. Under When incoming requests match, choose Edit expression and paste the matching expression.',
	]
	if (rate) {
		steps.push(
			'Under With the same characteristics, select IP.' +
				(wide
					? ' Enable Use custom counting expression and paste the counting expression below the matching expression into that field.'
					: ' Keep the default counting expression.'),
		)
		steps.push(
			'Set When rate exceeds to 1 request per 10 seconds. Choose Block and set Duration to ' +
				$('#duration').value +
				'.',
		)
	} else steps.push('Select Block under Then take action.')
	steps.push(
		'Review the scope and select Deploy. Check Security Events for matches. To roll back, disable the rule under Security rules.',
	)
	$('#steps').replaceChildren(...steps.map((step) => el('li', '', step)))
	$('#guide').href =
		'https://developers.cloudflare.com/waf/' +
		(rate ? 'rate-limiting-rules/create-zone-dashboard/' : 'custom-rules/create-dashboard/')
	const outputs = $('#outputs')
	outputs.replaceChildren()
	if (!selected.size) {
		outputs.textContent = 'Select at least one eligible path to generate a rule.'
		return
	}
	if (
		(wide && !host) ||
		(host &&
			(host.length > 253 ||
				!host
					.split('.')
					.every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part))))
	) {
		outputs.textContent = 'Enter a hostname without a scheme, port or path.'
		return
	}
	if (condition.length > 4096) {
		outputs.textContent =
			'Expression exceeds 4,096 characters. Select fewer paths and create separate rules.'
		return
	}
	output('Matching expression', wide ? scope : condition)
	if (wide) output('Counting expression', condition)
}
