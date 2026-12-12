package scribe

import (
	"bytes"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/html"
)

const htmlSpace = "\t\n\f\r "

// mixedActiveDeclaration reports static references from a single completed
// document. The result carries only fixed categories and counts.
func mixedActiveDeclaration(attempt httpAttemptResult) map[string]any {
	unknown := map[string]any{"state": "unknown"}
	resp := attempt.resp
	if resp.TLS == nil || resp.StatusCode != http.StatusOK ||
		len(resp.Header.Values("Content-Range")) != 0 || bytes.IndexByte(attempt.body, 0x1b) >= 0 {
		return unknown
	}
	document := resp.Request.URL
	if document.Scheme != "https" || !validBrowserAuthority(document) {
		return unknown
	}
	root := parseBoundedHTML(attempt)
	if root == nil {
		return unknown
	}

	upgrade, restrictBase, ambiguous := mixedCSP(resp.Header.Values("Content-Security-Policy"))
	if ambiguous {
		return unknown
	}
	if upgrade {
		return map[string]any{"state": "upgraded"}
	}

	base := document
	seenBase, relativeBeforeBase := false, false
	counts := map[string]any{}
	for node := root; node != nil; node = nextHTMLNode(node) {
		if node.Type != html.ElementNode {
			continue
		}
		if node.Namespace != "" {
			if node.Data == "script" || node.Data == "foreignObject" {
				return unknown
			}
			continue
		}
		switch node.Data {
		case "base":
			href, ok := htmlAttr(node, "href")
			if !ok || seenBase {
				continue
			}
			if relativeBeforeBase || !inHTMLHead(node) {
				return unknown
			}
			base = resolveHTMLHTTPURL(document, href)
			seenBase = true
			if restrictBase || base == nil {
				return unknown
			}
			continue
		case "meta":
			equiv, _ := htmlAttr(node, "http-equiv")
			if strings.EqualFold(equiv, "content-security-policy") && inHTMLHead(node) {
				content, _ := htmlAttr(node, "content")
				metaUpgrade, metaBase, unclear := mixedCSP([]string{content})
				if unclear || (metaBase && seenBase) || (metaUpgrade && len(counts) != 0) {
					return unknown
				}
				if metaUpgrade {
					return map[string]any{"state": "upgraded"}
				}
				restrictBase = restrictBase || metaBase
			}
			continue
		}

		category, rawURL, unsupported := activeDeclaration(node)
		if unsupported {
			return unknown
		}
		rawURL = trimHTMLURL(rawURL)
		if category == "" || rawURL == "" {
			continue
		}
		ref, err := url.Parse(rawURL)
		if err != nil {
			return unknown
		}
		relativeBeforeBase = relativeBeforeBase || (!seenBase && !ref.IsAbs())
		resolved := resolveHTMLHTTPURL(base, rawURL)
		if resolved == nil {
			return unknown
		}
		if resolved.Scheme == "http" && !trustworthyHTTPHost(resolved.Hostname()) {
			count, _ := counts[category].(int64)
			counts[category] = count + 1
		}
	}
	if len(counts) == 0 {
		return map[string]any{"state": "absent"}
	}
	return map[string]any{"state": "declared", "counts": counts}
}

func inHTMLHead(node *html.Node) bool {
	return node.Parent != nil && node.Parent.Namespace == "" && node.Parent.Data == "head"
}

// Reporting policy cannot upgrade a request, so the caller supplies only
// enforcing response fields or the contents of a CSP meta element.
func mixedCSP(values []string) (upgrade, restrictBase, ambiguous bool) {
	for _, field := range values {
		for _, policy := range strings.Split(field, ",") {
			for _, part := range strings.Split(policy, ";") {
				part = strings.Trim(part, htmlSpace)
				if part == "" {
					continue
				}
				name, tail := part, ""
				if i := strings.IndexAny(part, htmlSpace); i >= 0 {
					name, tail = part[:i], strings.Trim(part[i:], htmlSpace)
				}
				switch {
				case strings.EqualFold(name, "upgrade-insecure-requests"):
					upgrade = true
					ambiguous = ambiguous || tail != ""
				case strings.EqualFold(name, "base-uri"):
					restrictBase = true
				case strings.EqualFold(name, "sandbox"):
					ambiguous = true
				}
			}
		}
	}
	return upgrade, restrictBase, ambiguous
}

func activeDeclaration(node *html.Node) (category, rawURL string, unsupported bool) {
	switch node.Data {
	case "script":
		src, _ := htmlAttr(node, "src")
		_, nomodule := htmlAttr(node, "nomodule")
		if src == "" || !isActiveScript(node, nomodule) {
			return "", "", false
		}
		return "script", src, false
	case "link":
		href, _ := htmlAttr(node, "href")
		rel, _ := htmlAttr(node, "rel")
		_, disabled := htmlAttr(node, "disabled")
		as, _ := htmlAttr(node, "as")
		for _, value := range strings.FieldsFunc(rel, func(r rune) bool { return strings.ContainsRune(htmlSpace, r) }) {
			switch strings.ToLower(value) {
			case "stylesheet":
				kind, _ := htmlAttr(node, "type")
				if !disabled && (kind == "" || strings.EqualFold(strings.Trim(kind, htmlSpace), "text/css")) {
					return "stylesheet", href, false
				}
			case "modulepreload":
				return "", "", trimHTMLURL(href) != ""
			case "preload":
				switch strings.ToLower(strings.Trim(as, htmlSpace)) {
				case "script", "style", "worker", "font":
					return "", "", trimHTMLURL(href) != ""
				}
			}
		}
	case "frame":
		src, _ := htmlAttr(node, "src")
		return "frame", src, false
	case "iframe":
		if srcdoc, present := htmlAttr(node, "srcdoc"); present {
			return "", "", trimHTMLURL(srcdoc) != ""
		}
		src, _ := htmlAttr(node, "src")
		return "frame", src, false
	case "img", "source":
		srcset, _ := htmlAttr(node, "srcset")
		return "", "", trimHTMLURL(srcset) != ""
	case "object":
		data, _ := htmlAttr(node, "data")
		return "", "", trimHTMLURL(data) != ""
	case "embed":
		src, _ := htmlAttr(node, "src")
		return "", "", trimHTMLURL(src) != ""
	}
	return "", "", false
}

func isActiveScript(node *html.Node, nomodule bool) bool {
	kind, present := htmlAttr(node, "type")
	kind = strings.ToLower(strings.Trim(kind, htmlSpace))
	if kind == "module" {
		return true
	}
	if nomodule {
		return false
	}
	if !present {
		if language, _ := htmlAttr(node, "language"); language != "" {
			kind = "text/" + strings.ToLower(language)
		}
	}
	if kind == "" {
		return true
	}
	// The HTML script type must itself be a JavaScript MIME essence match.
	switch kind {
	case "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript",
		"text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
		"text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
		"text/x-ecmascript", "text/x-javascript":
		return true
	}
	return false
}

func trustworthyHTTPHost(host string) bool {
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}
