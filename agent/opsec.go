package agent

// browserUA is the default target User-Agent for outbound HTTP from agent
// shells (local; matches the noise governor default ARTEX_TARGET_USER_AGENT).
const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// opsecSpec is a code-owned tail: editing the DB prompt body cannot drop it.
// Target-facing artifacts must not name this console.
func opsecSpec() string {
	return `

**OPSEC (nothing that names this console may land on the target)**:
- Do not put this platform's product name, vendor, GitHub org, binary name, or any internal tool name into HTTP User-Agent, headers, cookies, query strings, filenames, file comments, SSH key comments (-C), crontab comments, systemd unit names, process names, webshell banners, or error pages. Access logs keep those strings.
- Outbound HTTP to the target: use curl -A "$BROWSER_UA" (the env is already set to a current Chrome-on-Windows UA). Do not send Go-http-client, curl/x.x, python-requests, or any default that names a scanner or this console.
- Persist and shells: random or site-native names (cache.php, .well-known/..., a local-looking systemd unit). Never a filename, module, or authorized_keys comment that names this console.`
}

func withBROWSERUA(env []string) []string {
	ua := "BROWSER_UA=" + browserUA
	if env == nil {
		return []string{ua}
	}
	return append(env, ua)
}
