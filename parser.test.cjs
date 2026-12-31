const test = require('node:test')
const assert = require('node:assert/strict')
const { readFileSync } = require('node:fs')
const { runInNewContext } = require('node:vm')
const { join } = require('node:path')

const source = readFileSync(join(__dirname, 'parser.js'), 'utf8')
const parse = runInNewContext(source + '\nparse', { URL })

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
