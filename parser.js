function parse(text, rules = suspiciousRules) {
	// Compile literal names and extensions once per file, never once per line.
	const literal = (value) => value.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
	const checks = rules.map((rule) => {
		const patterns = []
		if (rule.names?.length) {
			patterns.push(
				new RegExp('(?:^|[=/])(?:' + rule.names.map(literal).join('|') + ')(?=[/?&#;]|$)'),
			)
		}
		if (rule.extensions?.length) {
			patterns.push(
				new RegExp('(?:' + rule.extensions.map(literal).join('|') + ')(?=[/?&#;]|$)'),
			)
		}
		if (rule.pattern) patterns.push(rule.pattern)
		const exceptions = new Set((rule.except ?? []).map((path) => path.toLowerCase()))

		function matches(target) {
			const file = target.split(/[?#]/, 1)[0]
			// A public file can still receive a suspicious query string.
			const subject = exceptions.has(file) ? target.slice(file.length) : target
			return patterns.some((pattern) => pattern.test(subject))
		}

		return { ...rule, matches }
	})

	function sourceIP(obj, req, prefix) {
		const recorded =
			obj?.client_ip ??
			obj?.clientIp ??
			obj?.client?.ip ??
			obj?.['client.ip'] ??
			obj?.source?.ip ??
			obj?.['source.ip'] ??
			obj?.remote_addr ??
			obj?.remoteAddr ??
			obj?.remoteAddress ??
			obj?.remote_ip ??
			obj?.ip ??
			req?.remoteIp ??
			req?.remote_ip ??
			req?.client_ip ??
			req?.remoteAddress ??
			req?.ip
		const tagged = prefix.match(/(?:^|\s)(?:client_ip|remote_addr|remote_ip|ip)=([^\s,]+)/i)
		const token = recorded ?? tagged?.[1] ?? prefix.trim().split(/\s+/, 1)[0]
		if (typeof token !== 'string' || token.length > 64) return null
		const host =
			token.match(/^\[([a-f\d:.]+)\](?::\d+)?$/i)?.[1] ??
			token.replace(/^([\d.]+):\d+$/, '$1')
		if (
			/^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) &&
			host.split('.').every((n) => Number(n) <= 255)
		)
			return host
		if (host.includes(':') && /^[a-f\d:.]+$/i.test(host)) {
			try {
				return new URL('http://[' + host + ']/').hostname.slice(1, -1)
			} catch {}
		}
		return null
	}

	function inspectRequest(obj, raw) {
		const req = obj?.request ?? obj?.req ?? obj?.httpRequest
		const target =
			req?.url ??
			req?.path ??
			req?.requestUrl ??
			obj?.request_uri ??
			obj?.url?.path ??
			obj?.url ??
			obj?.uri ??
			obj?.path
		const requestLine =
			/\b(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)\s+((?:https?:\/\/|\/)[^\s"']*)/i
		const match = obj
			? [req, obj.message, obj.msg]
					.find((s) => typeof s === 'string' && requestLine.test(s))
					?.match(requestLine)
			: raw.match(requestLine)
		const method =
			req?.method ??
			req?.requestMethod ??
			obj?.method ??
			obj?.request_method ??
			obj?.http?.request?.method ??
			match?.[1]
		const url = target ?? match?.[2]
		if (
			typeof url !== 'string' ||
			(!method && !obj?.request_uri && !req && !obj?.url) ||
			!/^(?:https?:\/\/|\/)/i.test(url)
		)
			return
		const original = url.replace(/^https?:\/\/[^/]+/i, '')
		let path = original
		for (let i = 0; i < 2 && path.includes('%'); i++) {
			path = path.replace(/%([0-9a-f]{2})/gi, (_, hex) =>
				String.fromCharCode(parseInt(hex, 16)),
			)
		}
		path = path.replace(/\\/g, '/').toLowerCase()
		const hits = checks.filter((rule) => rule.matches(path))
		if (!hits.length) return
		const prefix = match ? match.input.slice(0, match.index) : ''
		const ip = sourceIP(obj, req, prefix)
		const status =
			req?.status ??
			obj?.status ??
			obj?.statusCode ??
			obj?.response?.status ??
			match?.input
				.slice(match.index + match[0].length)
				.match(/^(?:\s+HTTP\/[\d.]+)?["']?\s+(\d{3})\b/i)?.[1]
		const file = original.split(/[?#]/, 1)[0]
		const direct = hits.filter(
			(rule) => rule.cloudflare !== 'exclude' && rule.matches(file.toLowerCase()),
		)
		const rulePath =
			direct.length &&
			/^\/[a-zA-Z0-9._~+@/-]+$/.test(file) &&
			!file.split('/').some((part) => part === '.' || part === '..') &&
			!file.includes('//')
				? file
				: null
		return {
			ip,
			rulePath,
			original,
			reason: hits.map((rule) => rule.reason).join(' · '),
			preselect: direct.some((rule) => rule.cloudflare === 'select'),
			request: [method, url, status].filter(Boolean).join(' '),
		}
	}

	// Common and Combined access logs, optionally prefixed by the virtual host.
	const accessLine =
		/^\s*(?:(\S+)\s+)?(\S+)\s+\S+\s+\S+\s+\[(\d{2})\/([A-Za-z]{3})\/(\d{4}):(\d\d:\d\d:\d\d) ([+-]\d\d)(\d\d)\]\s+"((?:[^"\\]|\\.)*)"\s+(\d{3})\s+(\d+|-)(?:\s|$)/
	const months = 'jan feb mar apr may jun jul aug sep oct nov dec'.split(' ')

	function parseAccess(raw, match, index) {
		const [, host, client, day, mon, year, clock, offset, minutes, request, status, bytes] =
			match
		const month = String(months.indexOf(mon.toLowerCase()) + 1).padStart(2, '0')
		const time = Date.parse(
			year + '-' + month + '-' + day + 'T' + clock + offset + ':' + minutes,
		)
		const ip = sourceIP(null, null, client)
		const [, method, target] = request.match(/^(\S+)\s+(\S+)/) || []
		const flag = inspectRequest({ method, path: target, status, ip }, request)
		return {
			raw,
			index,
			ip,
			status,
			flag,
			target,
			host,
			bytes: bytes === '-' ? null : Number(bytes),
			time: Number.isFinite(time) ? time : null,
			level: /^[1-5]/.test(status) ? status[0] + 'xx' : 'OTHER',
			service: ip || client,
			message: request.replace(/\s+HTTP\/[\d.]+$/, ''),
		}
	}

	const events = []
	const levels = /\b(ERROR|ERR|FATAL|CRITICAL|WARN(?:ING)?|INFO|DEBUG|TRACE)\b/i
	const stamp =
		/^(?:\[)?((?:\d{4}-\d\d-\d\d[T ])?\d\d:\d\d:\d\d(?:[.,]\d+)?(?:Z|[+-]\d\d:\d\d)?)\]?/
	for (const raw of text.split(/\r?\n/)) {
		if (!raw.trim()) continue
		const access = raw.match(accessLine)
		if (access) {
			events.push(parseAccess(raw, access, events.length))
			if (events.length > 200000)
				throw Error('This file exceeds the limit of 200,000 entries.')
			continue
		}
		let obj
		if (raw.trimStart().startsWith('{')) {
			try {
				obj = JSON.parse(raw)
			} catch {}
		}
		const prefix = raw.match(stamp)?.[0] || ''
		let rest = raw.slice(prefix.length).trim()
		const severity = rest.match(levels)?.[0]
		if (!prefix && !obj && events.length && /^([ \t]+|Caused by:|Traceback )/.test(raw)) {
			events.at(-1).raw += '\n' + raw
			continue
		}
		const ts = obj?.timestamp ?? obj?.time ?? obj?.['@timestamp'] ?? raw.match(stamp)?.[1]
		let time =
			typeof ts === 'number'
				? ts < 1e11
					? ts * 1000
					: ts
				: Date.parse(
						(/^\d\d:/.test(ts) ? '1970-01-01T' : '') + String(ts).replace(',', '.'),
					)
		if (!Number.isFinite(new Date(time).getTime())) time = null
		const code = String(obj?.level ?? obj?.severity ?? severity ?? '').toUpperCase()
		const level = /^(ERR|ERROR|FATAL|CRITICAL)$/.test(code)
			? 'ERROR'
			: code.startsWith('WARN')
				? 'WARN'
				: /^(DEBUG|TRACE)$/.test(code)
					? 'DEBUG'
					: code === 'INFO'
						? code
						: 'OTHER'
		rest = rest.replace(
			/^\[?(ERROR|ERR|FATAL|CRITICAL|WARNING|WARN|INFO|DEBUG|TRACE)\b\]?[: ]*/i,
			'',
		)
		const tag = rest.match(/^\[([^\]]+)\]\s*/)
		events.push({
			raw,
			time,
			level,
			flag: inspectRequest(obj, raw),
			service: String(obj?.service ?? obj?.logger ?? tag?.[1] ?? '—'),
			message: String(
				obj?.message ?? obj?.msg ?? (obj ? raw : rest.slice(tag?.[0].length || 0) || raw),
			),
			index: events.length,
		})
		if (events.length > 200000) throw Error('This file exceeds the limit of 200,000 entries.')
	}
	if (!events.length || text.includes('\0')) throw Error('Choose a non-empty UTF-8 text file.')
	return events
}

function example() {
	const messages = [
		['INFO', 'api-gateway', 'GET /api/v1/products 200 OK'],
		['DEBUG', 'auth-service', 'Session token validated'],
		['INFO', 'order-service', 'Order created successfully'],
		['INFO', 'worker', 'Background job completed'],
		['INFO', 'payment-service', 'Payment authorized successfully'],
		['DEBUG', 'redis', 'Cache hit for product catalog'],
		['INFO', 'api-gateway', 'POST /api/v1/checkout 201 Created'],
		['WARN', 'worker', 'Queue processing delayed'],
		['INFO', 'postgres', 'Connection acquired from pool'],
	]
	let seed = 775
	const rand = () => (seed = (seed * 16807) % 2147483647) / 2147483647
	const lines = []
	const requests = {
		12: 'GET /.env 403',
		33: 'HEAD /config.yml 404',
		34: 'GET /.git/config 403',
		70: 'GET /backup.sql 404',
		90: 'GET /config/settings.yaml 403',
		108: 'GET /.env.local 404',
		109: 'GET /download?file=../.env 403',
		116: 'GET /.env 403',
	}
	for (let b = 0; b < 120; b++) {
		const spike = Math.max(0, 1 - Math.abs(b - 86) / 7, 0.65 - Math.abs(b - 34) / 5)
		const n = Math.floor(5 + rand() * 12 + 4 * Math.sin(b / 3) + spike * 27)
		for (let i = 0; i < n; i++) {
			const ts = new Date(Date.UTC(2026, 5, 12, 14, 0, b * 30 + (30 * i) / n)).toISOString()
			const [level, service, msg] =
				rand() < spike * 0.72 || (b === 119 && i === n - 3)
					? ['ERROR', 'payment-service', 'Payment gateway timeout after 5000 ms']
					: rand() < spike * 0.42
						? ['WARN', 'order-service', 'Retrying payment request']
						: messages[Math.floor(rand() * messages.length)]
			const ip = [12, 33, 34, 116].includes(b)
				? '203.0.113.42'
				: b === 70
					? '2001:db8::7'
					: '198.51.100.18'
			lines.push(
				ts +
					' ' +
					(i === 0 && requests[b]
						? 'INFO [api-gateway] client_ip=' + ip + ' ' + requests[b]
						: level + ' [' + service + '] ' + msg),
			)
		}
	}
	return lines.join('\n')
}
