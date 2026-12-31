const test = require('node:test')
const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { runInNewContext } = require('node:vm')
const { join } = require('node:path')

const source = readFileSync(join(__dirname, 'parser.js'), 'utf8')
const rulesSource = readFileSync(join(__dirname, 'suspicious-rules.js'), 'utf8')
const rules = runInNewContext(rulesSource + '\nsuspiciousRules')
const parse = runInNewContext(source + '\nparse', { URL, suspiciousRules: rules })

test('Detection rules have unique labels', () => {
	assert.equal(new Set(rules.map((rule) => rule.reason)).size, rules.length)
})

for (const rule of rules) {
	test(rule.reason, () => {
		const fields = [
			'reason',
			'names',
			'extensions',
			'pattern',
			'except',
			'cloudflare',
			'match',
			'ignore',
		]
		for (const key of Object.keys(rule))
			assert.ok(fields.includes(key), 'Unknown field: ' + key)
		assert.ok(rule.reason?.trim())
		assert.ok(rule.match?.startsWith('/') && rule.ignore?.startsWith('/'))
		assert.ok(['select', 'review', 'exclude'].includes(rule.cloudflare ?? 'review'))
		assert.ok(!rule.pattern?.global && !rule.pattern?.sticky)
		const check = (path) => parse('GET ' + path + ' HTTP/1.1', [rule])[0].flag
		assert.equal(check(rule.match)?.reason, rule.reason)
		assert.equal(check(rule.ignore), undefined)
		for (const path of rule.except ?? []) assert.equal(check(path), undefined)
	})
}

test('Exceptions apply only to the matching file and rule', () => {
	const custom = [{ reason: 'Config', extensions: ['.yaml'], except: ['/public/api.yaml'] }]
	const [allowed, nested, query] = parse(
		'GET /public/api.yaml?v=1\nGET /admin/api.yaml\nGET /public/api.yaml?file=secret.yaml',
		custom,
	)
	assert.equal(allowed.flag, undefined)
	assert.equal(nested.flag.rulePath, '/admin/api.yaml')
	assert.equal(nested.flag.preselect, false)
	assert.equal(query.flag.reason, 'Config')
	assert.equal(query.flag.rulePath, null)
})

test('Cloudflare selection is independent of labels and rule order', () => {
	const [map, env, query] = parse(
		'GET /app.js.map\nGET /.ENV\nGET /download?file=../.env',
		[...rules].reverse().map((rule) => ({ ...rule, reason: 'Renamed ' + rule.reason })),
	)
	assert.equal(map.flag.preselect, false)
	assert.equal(env.flag.preselect, true)
	assert.equal(query.flag.rulePath, null)
})

test('Combined log uses the request, not the referrer, and converts the offset to UTC', () => {
	const [row] = parse(
		'2001:db8::7 - - [01/Jan/2026:00:15:00 +0130] "GET /home HTTP/2.0" 301 452 "https://example.org/.env" "Browser"',
	)
	assert.equal(row.time, Date.parse('2025-12-31T22:45:00Z'))
	assert.equal(row.ip, '2001:db8::7')
	assert.equal(row.status, '301')
	assert.equal(row.level, '3xx')
	assert.equal(row.bytes, 452)
	assert.equal(row.flag, undefined)
})

test('Common log with optional virtual host retains the client IP and missing byte count', () => {
	for (const prefix of ['', 'example.org:443 ']) {
		const [row] = parse(
			prefix + '192.0.2.1 - - [20/Jun/2026:11:20:30 -0400] "GET /app.js.map HTTP/1.1" 404 -',
		)
		assert.equal(row.time, Date.parse('2026-06-20T15:20:30Z'))
		assert.equal(row.flag.ip, '192.0.2.1')
		assert.equal(row.flag.reason, 'Source map')
		assert.equal(row.bytes, null)
		assert.equal(row.level, '4xx')
	}
})
