# DAST Security Assessment Report

**Target:** `http://demo.testfire.net/`  
**Date:** 2026-12-17 12:33:33  
**Total Findings:** 9

---

## Executive Summary

Automated DAST assessment of `http://demo.testfire.net/` using OWASP ZAP with AI-assisted validation.

| Risk Level    | Count |
|---------------|-------|
| High          |     0 |
| Medium        |     3 |
| Low           |     3 |
| Informational |     3 |

## AI Triage Summary

| Metric | Value |
|--------|-------|
| ✅ True Positives  | **5** (confirmed exploitable) |
| ❌ False Positives | **4** (scanner noise)          |
| ❓ Unverified      | **0** (manual review)  |
| 📊 FP Rate         | **44.4%**                          |

---

## Vulnerability Matrix

| # | Status | Risk | Finding | Instances | CVSS Score | CVSS Severity | CWE |
|---|--------|------|---------|-----------|------------|---------------|-----|
| 1 | ❌ FP | Medium | Absence of Anti-CSRF Tokens | 1 | **6.5** | Medium | CWE-352 |
| 2 | ✅ TP | Medium | Content Security Policy (CSP) Header Not Set | 4 | **6.5** | Medium | CWE-693 |
| 3 | ✅ TP | Medium | Missing Anti-clickjacking Header | 2 | **6.5** | Medium | CWE-1021 |
| 4 | ✅ TP | Low | Cookie without SameSite Attribute | 1 | **3.9** | Low | CWE-1275 |
| 5 | ✅ TP | Low | Server Leaks Version Information via "Server" HTTP Response Header Field | 7 | **3.9** | Low | CWE-497 |
| 6 | ✅ TP | Low | X-Content-Type-Options Header Missing | 2 | **3.9** | Low | CWE-693 |
| 7 | ❌ FP | Informational | Information Disclosure - Suspicious Comments | 1 | — | — | CWE-615 |
| 8 | ❌ FP | Informational | Session Management Response Identified | 1 | — | — | — |
| 9 | ❌ FP | Informational | User Agent Fuzzer | 48 | — | — | — |

---

## Detailed Findings

### Absence of Anti-CSRF Tokens

**AI Triage:** ❌ **FALSE POSITIVE** (70% confidence)  
**Risk:** Medium | **CVSS:** 6.5 (Medium) | **CWE:** CWE-352  
**Instances:** 1

#### CVSS v3.1 Vector

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:H/A:N
```

#### AI Triage Reasoning

The only flagged form is the login form (action="doLogin") on login.jsp. It is a public, pre-authentication form with no sensitive state-changing action behind an existing session. Login CSRF has low impact, so the Medium rating is not supported by the evidence.

#### Description

The login form on the login page does not include an anti-forgery token. This means the site cannot confirm that a submission came from its own page. It is a low-impact issue because the form is the public sign-in page.

<details><summary>Full scanner description</summary>

No Anti-CSRF tokens were found in a HTML submission form. A cross-site request forgery is an attack that involves forcing a victim to send an HTTP request to a target destination without their knowledge or intent in order to perform an action as the victim. The underlying cause is application functionality using predictable URL/form actions in a repeatable way. The nature of the attack is that CSRF exploits the trust that a web site has for a user. By contrast, cross-site scripting (XSS) exploits the trust that a user has for a web site. Like XSS, CSRF attacks are not necessarily cross-site, but they can be. Cross-site request forgery is also known as CSRF, XSRF, one-click attack, session riding, confused deputy, and sea surf. CSRF attacks are effective in a number of situations, including: * The victim has an active session on the target site. * The victim is authenticated via HTTP auth on the target site. * The victim is on the same local network as the target site. CSRF has primarily been used to perform an action against a target site using the victim's privileges, but recent techniques have been discovered to disclose information by gaining access to the response. The risk of information disclosure is dramatically increased when the target site is vulnerable to XSS, because XSS can be used as a platform for CSRF, allowing the attack to operate within the bounds of the same-origin policy.

</details>

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/login.jsp |  |  | <form action="doLogin" method="post" name="login" id="login" onsubmit="return (confirminput(login));"> |

#### Exploitation Technique

An attacker could in theory host a page that submits a login request to the application, signing a victim into an attacker-controlled account (login CSRF). Impact is limited because the form is a pre-authentication login page and the evidence shows no other state-changing form.

#### Payload Variants

- `<form action="doLogin" method="post" name="login" id="login" onsubmit="return (confirminput(login));">`

#### Proof of Concept

1. Send GET http://demo.testfire.net/login.jsp.
2. Inspect the response HTML and find the form <form action="doLogin" method="post" name="login" id="login" ...>.
3. Confirm the form contains no anti-CSRF token field. Note that it is a public login form with no sensitive action.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/login.jsp`
- Evidence Match: `<form action="doLogin" method="post" name="login" id="login" onsubmit="return (confirminput(login));">`

#### Business Impact

Limited risk. An attacker could at most trick a user into signing in to an attacker-controlled account, which could confuse users or capture their later activity.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Monitor login attempts whose Origin or Referer header does not match the site's own domain. Alert on unusual login patterns such as sign-ins immediately followed by unexpected activity.

#### Remediation

<p>Phase: Architecture and Design</p><p>Use a vetted library or framework that does not allow this weakness to occur or provides constructs that make this weakness easier to avoid.</p><p>For example, use anti-CSRF packages such as the OWASP CSRFGuard.</p><p></p><p>Phase: Implementation</p><p>Ensure that your application is free of cross-site scripting issues, because most CSRF defenses can be bypassed using attacker-controlled script.</p><p></p><p>Phase: Architecture and Design</p><p>Generate a unique nonce for each form, place the nonce into the form, and verify the nonce upon receipt of the form. Be sure that the nonce is not predictable (CWE-330).</p><p>Note that this can be bypassed using XSS.</p><p></p><p>Identify especially dangerous operations. When the user performs a dangerous operation, send a separate confirmation request to ensure that the user intended to perform that operation.</p><p>Note that this can be bypassed using XSS.</p><p></p><p>Use the ESAPI Session Management control.</p><p>This control includes a component for CSRF.</p><p></p><p>Do not use the GET method for any request that triggers a state change.</p><p></p><p>Phase: Implementation</p><p>Check the HTTP Referer header to see if the request originated from an expected page. This could break legitimate functionality, because users or proxies may have disabled sending the Referer for privacy reasons.</p>

```
// Java servlet/JSP: issue and validate a per-session token (or use a framework such as Spring Security)
// On GET login.jsp:
String token = java.util.UUID.randomUUID().toString();
session.setAttribute("csrfToken", token);
// In the form: <input type="hidden" name="csrfToken" value="${csrfToken}">
// In doLogin:
if (!token.equals(request.getParameter("csrfToken"))) { response.sendError(403); return; }
// Also set SameSite=Lax/Strict on the session cookie and validate the Origin header.
```

---

### Content Security Policy (CSP) Header Not Set

**AI Triage:** ✅ **TRUE POSITIVE** (70% confidence)  
**Risk:** Medium | **CVSS:** 6.5 (Medium) | **CWE:** CWE-693  
**Instances:** 4

#### CVSS v3.1 Vector

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
```

#### AI Triage Reasoning

The scan reports the CSP header missing on HTML pages (/ and /login.jsp), and the evidence records no CSP header. robots.txt is a static file where CSP is not relevant, but the missing header on the application pages is a valid hardening gap.

#### Description

The website's pages are served without a Content Security Policy header. This header tells browsers which content sources are trusted. It is missing on the home page and login page, and on one static file.

<details><summary>Full scanner description</summary>

Content Security Policy (CSP) is an added layer of security that helps to detect and mitigate certain types of attacks, including Cross Site Scripting (XSS) and data injection attacks. These attacks are used for everything from data theft to site defacement or distribution of malware. CSP provides a set of standard HTTP headers that allow website owners to declare approved sources of content that browsers should be allowed to load on that page — covered types are JavaScript, CSS, HTML frames, fonts, images and embeddable objects such as Java applets, ActiveX, audio and video files.

</details>

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/ |  |  |  |
| GET | http://demo.testfire.net/login.jsp |  |  |  |
| GET | http://demo.testfire.net/robots.txt |  |  |  |
| GET | http://demo.testfire.net/sitemap.xml |  |  |  |

#### Exploitation Technique

Without a CSP, the browser has no policy restricting which scripts and resources load. If a separate injection flaw exists, this removes a defence-in-depth layer and makes script injection easier to exploit. The header's absence is not directly exploitable on its own.

#### Payload Variants

_No payload data in ZAP evidence_

#### Proof of Concept

1. Send GET http://demo.testfire.net/.
2. Inspect the response headers and confirm no Content-Security-Policy header is present.
3. Repeat for http://demo.testfire.net/login.jsp and note robots.txt is a static file where the header matters less.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/`

**Evidence 2:** `GET http://demo.testfire.net/login.jsp`

**Evidence 3:** `GET http://demo.testfire.net/robots.txt`

#### Business Impact

Increases the damage if another flaw allows malicious script injection, which could expose customer data or sessions. It is a hardening gap, not a direct breach.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Enable CSP report-uri/report-to so browsers report violations, and monitor those reports for unexpected script sources. Review web logs for injection attempts.

#### Remediation

<p>Ensure that your web server, application server, load balancer, etc. is configured to set the Content-Security-Policy header.</p>

```
# Apache/Tomcat example: add to the web server config
Header always set Content-Security-Policy "default-src 'self'; frame-ancestors 'self'; object-src 'none'"

<!-- Or in web.xml with a servlet filter -->
// response.setHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'self'; object-src 'none'");
```

---

### Missing Anti-clickjacking Header

**AI Triage:** ✅ **TRUE POSITIVE** (72% confidence)  
**Risk:** Medium | **CVSS:** 6.5 (Medium) | **CWE:** CWE-1021  
**Instances:** 2

#### CVSS v3.1 Vector

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
```

#### AI Triage Reasoning

The evidence shows neither X-Frame-Options nor a CSP frame-ancestors directive on the home page and login page. The login page is a sensitive page that can be framed, so the finding is valid.

#### Description

The home page and login page can be embedded inside another website's frame because no anti-framing header is set. A malicious site could use this to overlay deceptive content and trick visitors into clicking.

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/ | x-frame-options |  |  |
| GET | http://demo.testfire.net/login.jsp | x-frame-options |  |  |

#### Exploitation Technique

An attacker could embed the login page in a hidden frame on a malicious site and trick a user into interacting with it unknowingly. This could lead to credential entry or unintended actions through UI redress.

#### Payload Variants

- `x-frame-options`

#### Proof of Concept

1. Send GET http://demo.testfire.net/.
2. Review the response headers and confirm there is no X-Frame-Options and no CSP frame-ancestors directive.
3. Repeat for http://demo.testfire.net/login.jsp and confirm the same result.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/`

**Evidence 2:** `GET http://demo.testfire.net/login.jsp`

#### Business Impact

Customers could be tricked into actions or credential entry on a disguised page, risking account compromise and reputational damage.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Monitor for Referer headers from unknown third-party origins on login requests. Use CSP violation reporting where available.

#### Remediation

<p>Modern Web browsers support the Content-Security-Policy and X-Frame-Options HTTP headers. Ensure one of them is set on all web pages returned by your site/app.</p><p>If you expect the page to be framed only by pages on your server (e.g. it's part of a FRAMESET) then you'll want to use SAMEORIGIN, otherwise if you never expect the page to be framed, you should use DENY. Alternatively consider implementing Content Security Policy's "frame-ancestors" directive.</p>

```
# Apache
Header always set X-Frame-Options "DENY"
Header always set Content-Security-Policy "frame-ancestors 'none'"

<!-- Tomcat web.xml: HttpHeaderSecurityFilter -->
<filter>
  <filter-name>httpHeaderSecurity</filter-name>
  <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
  <init-param><param-name>antiClickJackingOption</param-name><param-value>DENY</param-value></init-param>
</filter>
```

---

### Cookie without SameSite Attribute

**AI Triage:** ✅ **TRUE POSITIVE** (75% confidence)  
**Risk:** Low | **CVSS:** 3.9 (Low) | **CWE:** CWE-1275  
**Instances:** 1

#### CVSS v3.1 Vector

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
```

#### AI Triage Reasoning

The evidence shows a Set-Cookie for JSESSIONID on login.jsp, and the SameSite attribute is not set. The session cookie is security-relevant, so the finding is valid, though the impact is limited.

#### Description

The session cookie (JSESSIONID) set by the login page does not include the SameSite attribute. Browsers may therefore send it along with requests that originate from other websites.

<details><summary>Full scanner description</summary>

A cookie has been set without the SameSite attribute, which means that the cookie can be sent as a result of a 'cross-site' request. The SameSite attribute is an effective counter measure to cross-site request forgery, cross-site script inclusion, and timing attacks.

</details>

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/login.jsp | JSESSIONID |  | Set-Cookie: JSESSIONID |

#### Exploitation Technique

Because the session cookie lacks SameSite, browsers may attach it to cross-site requests. This can make cross-site request forgery against authenticated users easier. The risk depends on whether the application also has state-changing actions that lack anti-CSRF protection.

#### Payload Variants

- `Set-Cookie: JSESSIONID`

#### Proof of Concept

1. Send GET http://demo.testfire.net/login.jsp.
2. Inspect the response headers for Set-Cookie: JSESSIONID.
3. Confirm the cookie has no SameSite attribute.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/login.jsp`
- Evidence Match: `Set-Cookie: JSESSIONID`

#### Business Impact

Raises the chance that a malicious site could trigger actions in a logged-in user's session, affecting customer accounts and trust.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Monitor for authenticated state-changing requests with cross-origin Origin or Referer headers. Alert on session use from unexpected contexts.

#### Remediation

<p>Ensure that the SameSite attribute is set to either 'lax' or ideally 'strict' for all cookies.</p>

```
<!-- Tomcat context.xml -->
<CookieProcessor sameSiteCookies="strict" />

<!-- Or Servlet 6 web.xml -->
<session-config>
  <cookie-config>
    <http-only>true</http-only>
    <secure>true</secure>
    <attribute><attribute-name>SameSite</attribute-name><attribute-value>Strict</attribute-value></attribute>
  </cookie-config>
</session-config>
```

---

### Server Leaks Version Information via "Server" HTTP Response Header Field

**AI Triage:** ✅ **TRUE POSITIVE** (80% confidence)  
**Risk:** Low | **CVSS:** 3.9 (Low) | **CWE:** CWE-497  
**Instances:** 7

#### CVSS v3.1 Vector

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
```

#### AI Triage Reasoning

The evidence shows the Server header values 'Apache-Coyote/1.1' on the application root, so the disclosure is real. The 'Zscaler/6.2' match likely comes from an intermediary proxy rather than the application server, so it is less relevant. The issue is low risk because it only helps attacker reconnaissance.

#### Description

The web server reports its product name and version in every response header. This was seen on the site's home page. The information helps outsiders identify which known weaknesses may apply to the server.

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net |  |  | Apache-Coyote/1.1 |
| GET | http://demo.testfire.net/ |  |  | Apache-Coyote/1.1 |
| GET | http://demo.testfire.net/ |  |  | Zscaler/6.2 |
| GET | http://demo.testfire.net/login.jsp |  |  | Apache-Coyote/1.1 |
| GET | http://demo.testfire.net/login.jsp |  |  | Zscaler/6.2 |
| GET | http://demo.testfire.net/robots.txt |  |  | Zscaler/6.2 |
| GET | http://demo.testfire.net/sitemap.xml |  |  | Zscaler/6.2 |

#### Exploitation Technique

An attacker can read the disclosed server product and version to look up known vulnerabilities for that release. This narrows and speeds up targeted attacks, but the header does not give access on its own.

#### Payload Variants

- `Apache-Coyote/1.1`
- `Zscaler/6.2`

#### Proof of Concept

1. Send a GET request to http://demo.testfire.net/.
2. Inspect the response headers.
3. Observe that the Server header contains 'Apache-Coyote/1.1'.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net`
- Evidence Match: `Apache-Coyote/1.1`

**Evidence 2:** `GET http://demo.testfire.net/`
- Evidence Match: `Apache-Coyote/1.1`

**Evidence 3:** `GET http://demo.testfire.net/`
- Evidence Match: `Zscaler/6.2`

#### Business Impact

Version details make it easier for attackers to plan targeted attacks against the site. The direct risk is low, but it supports reconnaissance.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Monitor for scanners and clients that fingerprint the server through repeated requests to the root and error pages. Alert on bursts of requests that probe for version-specific paths.

#### Remediation

<p>Ensure that your web server, application server, load balancer, etc. is configured to suppress the "Server" header or provide generic details.</p>

```
# Apache Tomcat server.xml - suppress the Server header value
<Connector port="8080" protocol="HTTP/1.1" server=" " />

# If fronted by Apache httpd:
ServerTokens Prod
ServerSignature Off
# Also configure any upstream proxy to strip or genericize the Server header.
```

---

### X-Content-Type-Options Header Missing

**AI Triage:** ✅ **TRUE POSITIVE** (70% confidence)  
**Risk:** Low | **CVSS:** 3.9 (Low) | **CWE:** CWE-693  
**Instances:** 2

#### CVSS v3.1 Vector

```
CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N
```

#### AI Triage Reasoning

The evidence lists the x-content-type-options header as missing on two HTML pages (the root and login.jsp). The missing header is a real configuration gap, but it matters little for these pages, so the impact is limited.

#### Description

The site does not send the X-Content-Type-Options security header. It was missing on the home page and the login page. This header tells browsers not to guess a file's type, which reduces certain content-confusion attacks.

<details><summary>Full scanner description</summary>

The Anti-MIME-Sniffing header X-Content-Type-Options was not set to 'nosniff'. This allows older versions of Internet Explorer and Chrome to perform MIME-sniffing on the response body, potentially causing the response body to be interpreted and displayed as a content type other than the declared content type. Current (early 2014) and legacy versions of Firefox will use the declared content type (if one is set), rather than performing MIME-sniffing.

</details>

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/ | x-content-type-options |  |  |
| GET | http://demo.testfire.net/login.jsp | x-content-type-options |  |  |

#### Exploitation Technique

Without the nosniff directive, some older browsers may guess a response's content type. If an attacker could place user-controlled content on the site, that content could be interpreted as a different, executable type. No such content was shown in the evidence.

#### Payload Variants

_No payload data in ZAP evidence_

#### Proof of Concept

1. Send a GET request to http://demo.testfire.net/login.jsp.
2. Inspect the response headers.
3. Observe that no X-Content-Type-Options header is present.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/`

**Evidence 2:** `GET http://demo.testfire.net/login.jsp`

#### Business Impact

The missing header slightly weakens browser-side protections for users, especially on the login page. The likelihood and impact are low.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Run periodic header-compliance scans, and add a CI check that fails if X-Content-Type-Options: nosniff is absent. Monitor for unexpected content-type mismatches on uploaded or user-supplied content.

#### Remediation

<p>Ensure that the application/web server sets the Content-Type header appropriately, and that it sets the X-Content-Type-Options header to 'nosniff' for all web pages.</p><p>If possible, ensure that the end user uses a standards-compliant and modern web browser that does not perform MIME-sniffing at all, or that can be directed by the web application/web server to not perform MIME-sniffing.</p>

```
<!-- web.xml: Tomcat HttpHeaderSecurityFilter -->
<filter>
  <filter-name>httpHeaderSecurity</filter-name>
  <filter-class>org.apache.catalina.filters.HttpHeaderSecurityFilter</filter-class>
  <init-param>
    <param-name>antiClickJackingEnabled</param-name>
    <param-value>true</param-value>
  </init-param>
  <init-param>
    <param-name>blockContentTypeSniffingEnabled</param-name>
    <param-value>true</param-value>
  </init-param>
</filter>
<filter-mapping>
  <filter-name>httpHeaderSecurity</filter-name>
  <url-pattern>/*</url-pattern>
</filter-mapping>
```

---

### Information Disclosure - Suspicious Comments

**AI Triage:** ❌ **FALSE POSITIVE** (60% confidence)  
**Risk:** Informational | **CVSS:** N/A | **CWE:** CWE-615  
**Instances:** 1

#### CVSS v3.1 Vector

_Not available_

#### AI Triage Reasoning

The only match is the word 'admin' on the login page, and the evidence does not show the surrounding comment text. It cannot be confirmed that the comment holds sensitive data such as credentials or internal paths, so the impact gate is not met.

#### Description

The login page contains text that the scanner flagged as a possible developer comment, matching the word 'admin'. The scanner's keyword match alone does not show that sensitive information is exposed, so manual review of the page source is recommended.

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/login.jsp |  |  | admin |

#### Exploitation Technique

If a developer comment did contain internal details, an attacker could use it to learn about the application's structure. The evidence shows only the keyword, so no concrete abuse path is demonstrated.

#### Payload Variants

- `admin`

#### Proof of Concept

1. Send a GET request to http://demo.testfire.net/login.jsp.
2. View the response body source.
3. Locate the occurrence of the match 'admin' and review the surrounding comment.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/login.jsp`
- Evidence Match: `admin`

#### Business Impact

There is no confirmed business risk from the evidence. If the comments do reveal internal details, they could slightly help an attacker.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Add a build-pipeline check that strips or flags HTML comments containing keywords such as admin, password or TODO. Review page source before each release.

#### Remediation

<p>Remove all comments that return information that may help an attacker and fix any underlying problems they refer to.</p>

```
<%-- Use server-side JSP comments, which are not sent to the client --%>
<%-- internal note: not rendered in the response --%>
<!-- Remove HTML comments containing internal details before release -->
```

---

### Session Management Response Identified

**AI Triage:** ❌ **FALSE POSITIVE** (85% confidence)  
**Risk:** Informational | **CVSS:** N/A | **CWE:** N/A  
**Instances:** 1

#### CVSS v3.1 Vector

_Not available_

#### AI Triage Reasoning

This is an informational ZAP alert that only records the presence of a JSESSIONID session token on the login page, which is expected behaviour. It does not describe a vulnerability, and the evidence shows no weakness in the session handling.

#### Description

The scanner noted that the login page issues a session cookie named JSESSIONID. This is normal behaviour for web applications and is reported only so the scanner can track sessions. It is not a vulnerability.

<details><summary>Full scanner description</summary>

The given response has been identified as containing a session management token. The 'Other Info' field contains a set of header tokens that can be used in the Header Based Session Management Method. If the request is in a context which has a Session Management Method set to "Auto-Detect" then this rule will change the session management to use the tokens identified.

</details>

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net/login.jsp | JSESSIONID |  | JSESSIONID |

#### Exploitation Technique

No weakness is shown by this alert. The session cookie's cookie flags and its post-login behaviour would need separate testing for any session-related abuse.

#### Payload Variants

- `JSESSIONID`

#### Proof of Concept

1. Send a GET request to http://demo.testfire.net/login.jsp.
2. Inspect the response headers.
3. Observe that a session cookie named JSESSIONID is issued.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net/login.jsp`
- Evidence Match: `JSESSIONID`

#### Business Impact

There is no direct business risk from this observation. It is an informational note about normal session handling.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Monitor for session-token reuse from multiple IP addresses and for session fixation attempts. Confirm that a new session ID is issued after login.

#### Remediation

<p>This is an informational alert rather than a vulnerability and so there is nothing to fix.</p>

```
<!-- web.xml: harden the session cookie -->
<session-config>
  <cookie-config>
    <http-only>true</http-only>
    <secure>true</secure>
  </cookie-config>
</session-config>
```

---

### User Agent Fuzzer

**AI Triage:** ❌ **FALSE POSITIVE** (80% confidence)  
**Risk:** Informational | **CVSS:** N/A | **CWE:** N/A  
**Instances:** 48

#### CVSS v3.1 Vector

_Not available_

#### AI Triage Reasoning

The evidence lists only the fuzzed User-Agent values and does not show any status code or response body difference from the baseline. The alert is Informational, has no CWE mapping, and by design flags response variation. That variation is commonly benign, such as mobile or legacy-browser content negotiation.

#### Description

The scanner sent requests to the home page of demo.testfire.net with different browser identifiers (User-Agent values). It flags any change in the response. This is an informational observation, and the evidence does not show a security weakness.

#### Affected Instances

| Method | URL | Parameter | Attack | Evidence |
|---|---|---|---|---|
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0) |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0 |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0 |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp) |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4 |  |
| GET | http://demo.testfire.net | Header User-Agent | Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16 |  |
| GET | http://demo.testfire.net | Header User-Agent | msnbot/1.1 (+http://search.msn.com/msnbot.htm) |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0) |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0 |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0 |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp) |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4 |  |
| GET | http://demo.testfire.net/ | Header User-Agent | Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16 |  |
| GET | http://demo.testfire.net/ | Header User-Agent | msnbot/1.1 (+http://search.msn.com/msnbot.htm) |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0) |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0 |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0 |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp) |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4 |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16 |  |
| GET | http://demo.testfire.net/robots.txt | Header User-Agent | msnbot/1.1 (+http://search.msn.com/msnbot.htm) |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1) |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0) |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Trident/7.0; rv:11.0) like Gecko |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/75.0.3739.0 Safari/537.36 Edg/75.0.109.0 |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36 |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:93.0) Gecko/20100101 Firefox/91.0 |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html) |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (compatible; Yahoo! Slurp; http://help.yahoo.com/help/us/ysearch/slurp) |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (iPhone; CPU iPhone OS 8_0_2 like Mac OS X) AppleWebKit/600.1.4 (KHTML, like Gecko) Version/8.0 Mobile/12A366 Safari/600.1.4 |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | Mozilla/5.0 (iPhone; U; CPU iPhone OS 3_0 like Mac OS X; en-us) AppleWebKit/528.18 (KHTML, like Gecko) Version/4.0 Mobile/7A341 Safari/528.16 |  |
| GET | http://demo.testfire.net/sitemap.xml | Header User-Agent | msnbot/1.1 (+http://search.msn.com/msnbot.htm) |  |

#### Exploitation Technique

A different response for particular User-Agent values could expose alternate content paths, such as legacy or mobile views, that are less well tested. An attacker could spoof those values to reach that content. The evidence does not show any such difference or any sensitive content.

#### Payload Variants

- `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)`
- `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)`
- `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)`

#### Proof of Concept

1. Send a GET request to http://demo.testfire.net with the User-Agent header set to 'Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)'.
2. Repeat the request with the User-Agent values 'Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)' and 'Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)'.
3. Compare each response status code and body hash with the baseline response. The supplied evidence does not show any difference, so this cannot be confirmed.

#### HTTP Evidence

**Evidence 1:** `GET http://demo.testfire.net`
- Attack Payload: `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)`

**Evidence 2:** `GET http://demo.testfire.net`
- Attack Payload: `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)`

**Evidence 3:** `GET http://demo.testfire.net`
- Attack Payload: `Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)`

#### Business Impact

Minimal direct risk. Differing responses by browser type are usually normal. They only matter if they expose untested or less-protected content paths.

#### Detection Evasion (Defenders: configure WAF/IDS to detect these)

Monitor for unusual or legacy User-Agent strings sent in rapid succession from one source, which can indicate automated scanning. Do not rely on User-Agent for access control, because it is trivially spoofed.

#### Remediation



```
No fix is required. As good practice, make sure no security controls depend on the User-Agent header.
```text
# Server-side policy
# Apply the same authentication, authorization and input validation to every request,
# whatever the User-Agent value is.
```
```

---

## Metrics

| Category | Count |
|----------|-------|
| `offensive-generic` | 8 |
| `offensive-csrf` | 1 |

---

*Generated by ZAP Scan Agent | 2026-12-17 12:33:33 | Target: http://demo.testfire.net/*
