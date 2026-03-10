# header-inspect-cli

Quick CLI tool to inspect HTTP response headers. Built this because I kept forgetting to check security headers manually with curl.

## Why

Sometimes you just need to see what headers a server is sending back without firing up browser dev tools or writing a quick Python script. This does that.

## Install

```bash
pip install -r requirements.txt
```

That's it. Only dependency is `requests`.

## Usage

Basic usage:
```bash
python header_inspect.py https://example.com
```

Output as JSON (handy for scripting):
```bash
python header_inspect.py -f json https://example.com
```

Table format (looks nicer):
```bash
python header_inspect.py -t table https://example.com
```

Filter headers by name:
```bash
python header_inspect.py --filter content https://example.com
python header_inspect.py --filter security https://example.com
```

Security header check (tells you what's missing):
```bash
python header_inspect.py -s https://example.com
```

Don't follow redirects:
```bash
python header_inspect.py --no-redirect https://example.com
```

Custom timeout:
```bash
python header_inspect.py -t 30 https://slow-site.com
```

Custom User-Agent:
```bash
python header_inspect.py -u "Mozilla/5.0 (compatible; MyBot/1.0)" https://example.com
```

Quiet mode (headers only):
```bash
python header_inspect.py -q https://example.com
```

Disable colored output:
```bash
python header_inspect.py --no-color https://example.com
```

Force colored output (e.g., for piping to a file):
```bash
python header_inspect.py --force-color https://example.com
```

## Output

Default output shows:
- Request URL (and final URL if redirected)
- Status code (color-coded by status type)
- Response time
- Timestamp
- All headers sorted alphabetically

Security check adds a quick analysis of common security headers like HSTS, CSP, X-Frame-Options, etc.

## Colors

Output is colorized by default when running in a terminal:
- **Green**: 2xx status codes, security headers present
- **Cyan**: 3xx status codes, header names
- **Yellow**: 4xx status codes
- **Red**: 5xx status codes, missing security headers

Colors are automatically disabled when:
- Output is piped to a file or another command
- The `NO_COLOR` environment variable is set
- The `--no-color` flag is used

## Notes

- Only supports HTTP and HTTPS URLs
- Default timeout is 10 seconds
- Follows redirects by default

## License

Do whatever you want with it.
