package scribe

import (
	"bytes"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/net/html"
)

const htmlBodyLimit = 16 << 10

// parseBoundedHTML constructs a scripting-enabled HTML tree from one complete,
// unencoded document in a supported character encoding.
func parseBoundedHTML(attempt httpAttemptResult) *html.Node {
	resp := attempt.resp
	if attempt.truncated || len(attempt.body) == 0 || len(attempt.body) > htmlBodyLimit ||
		len(resp.Header.Values("Content-Encoding")) != 0 || len(resp.Header.Values("Content-Disposition")) != 0 {
		return nil
	}
	types := resp.Header.Values("Content-Type")
	if len(types) != 1 {
		return nil
	}
	mediaType, params, err := mime.ParseMediaType(types[0])
	if err != nil || mediaType != "text/html" || !utf8.Valid(attempt.body) ||
		bytes.IndexByte(attempt.body, 0) >= 0 {
		return nil
	}
	// ASCII documents parse identically in the supported encodings. For
	// non-ASCII markup, require an explicit UTF-8 transport encoding.
	if !strings.EqualFold(params["charset"], "utf-8") {
		if params["charset"] != "" && !strings.EqualFold(params["charset"], "us-ascii") {
			return nil
		}
		for _, b := range attempt.body {
			if b >= 0x80 {
				return nil
			}
		}
	}

	root, err := html.Parse(bytes.NewReader(attempt.body))
	if err != nil {
		return nil
	}
	return root
}

// passwordFormActionState classifies static HTML form declarations from the
// completed exchange. It retains no URLs or form fields in the result.
func passwordFormActionState(attempt httpAttemptResult) string {
	resp := attempt.resp
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnauthorized {
		return "unknown"
	}
	root := parseBoundedHTML(attempt)
	if root == nil {
		return "unknown"
	}

	document := resp.Request.URL
	if !validBrowserAuthority(document) {
		return "unknown"
	}
	ids := make(map[string]*html.Node)
	var baseHref *string
	var controls, submitOverrides []*html.Node
	ambiguous := false
	for node := root; node != nil; node = nextHTMLNode(node) {
		if node.Type != html.ElementNode {
			continue
		}
		if id, ok := htmlAttr(node, "id"); ok && id != "" && ids[id] == nil {
			ids[id] = node
		}
		if node.Namespace != "" {
			continue
		}
		switch node.Data {
		case "base":
			if href, ok := htmlAttr(node, "href"); ok && baseHref == nil {
				baseHref = &href
			}
		case "meta":
			if value, _ := htmlAttr(node, "http-equiv"); strings.EqualFold(value, "content-security-policy") {
				ambiguous = true
			}
		case "input", "button":
			kind, _ := htmlAttr(node, "type")
			kind = strings.ToLower(kind)
			if node.Data == "input" && kind == "password" && submittablePasswordField(node) {
				controls = append(controls, node)
			}
			if node.Data == "input" && (kind == "submit" || kind == "image") ||
				node.Data == "button" && kind != "button" && kind != "reset" {
				_, action := htmlAttr(node, "formaction")
				_, method := htmlAttr(node, "formmethod")
				if action || method {
					submitOverrides = append(submitOverrides, node)
				}
			}
		}
	}
	overrides := make(map[*html.Node]bool, len(submitOverrides))
	for _, node := range submitOverrides {
		overrides[formOwner(node, ids)] = true
	}
	ambiguous = ambiguous || len(resp.Header.Values("Content-Security-Policy")) > 0

	base := document
	if baseHref != nil {
		base = resolveHTMLHTTPURL(document, *baseHref)
	}

	unknown := false
	for _, input := range controls {
		form := formOwner(input, ids)
		if form == nil {
			continue
		}
		if overrides[form] || ambiguous {
			unknown = true
			continue
		}
		method, _ := htmlAttr(form, "method")
		if strings.EqualFold(method, "dialog") {
			continue
		}
		action, _ := htmlAttr(form, "action")
		action = trimHTMLURL(action)
		destination := document
		if action != "" {
			destination = resolveHTMLHTTPURL(base, action)
		}
		if destination == nil {
			unknown = true
		} else if destination.Scheme == "http" {
			return "http"
		}
	}
	if unknown {
		return "unknown"
	}
	return "absent"
}

// Template contents are inert. Walk foreign subtrees so HTML integration
// points still participate in document order.
func nextHTMLNode(node *html.Node) *html.Node {
	if node.FirstChild != nil && !(node.Type == html.ElementNode && node.Namespace == "" && node.Data == "template") {
		return node.FirstChild
	}
	for node != nil && node.NextSibling == nil {
		node = node.Parent
	}
	if node == nil {
		return nil
	}
	return node.NextSibling
}

func htmlAttr(node *html.Node, name string) (string, bool) {
	for _, attr := range node.Attr {
		if attr.Namespace == "" && attr.Key == name {
			return attr.Val, true
		}
	}
	return "", false
}

func submittablePasswordField(node *html.Node) bool {
	name, _ := htmlAttr(node, "name")
	_, disabled := htmlAttr(node, "disabled")
	if name == "" || disabled {
		return false
	}
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Namespace != "" {
			return false
		}
		if parent.Data == "datalist" {
			return false
		}
		// The first legend exception within a disabled fieldset depends on
		// the constructed tree, so check whether the control is in that legend.
		if parent.Data == "fieldset" {
			if _, disabled := htmlAttr(parent, "disabled"); disabled && !inFirstLegend(node, parent) {
				return false
			}
		}
	}
	return true
}

func inFirstLegend(node, fieldset *html.Node) bool {
	for child := fieldset.FirstChild; child != nil; child = child.NextSibling {
		if child.Type == html.ElementNode && child.Data == "legend" && child.Namespace == "" {
			for ancestor := node.Parent; ancestor != fieldset; ancestor = ancestor.Parent {
				if ancestor == child {
					return true
				}
			}
			return false
		}
	}
	return false
}

func formOwner(node *html.Node, ids map[string]*html.Node) *html.Node {
	if id, explicit := htmlAttr(node, "form"); explicit {
		if owner := ids[id]; owner != nil && owner.Data == "form" && owner.Namespace == "" {
			return owner
		}
		return nil
	}
	for parent := node.Parent; parent != nil; parent = parent.Parent {
		if parent.Data == "form" && parent.Namespace == "" {
			return parent
		}
	}
	return nil
}

func trimHTMLURL(raw string) string {
	return strings.Trim(raw, "\t\n\r\f ")
}

// Resolve only the URL subset where RFC reference resolution and browser
// special-URL parsing agree on scheme and a valid authority.
func resolveHTMLHTTPURL(base *url.URL, value string) *url.URL {
	raw := trimHTMLURL(value)
	if strings.ContainsAny(raw, "\\") || strings.HasPrefix(raw, "///") ||
		strings.IndexFunc(raw, func(r rune) bool { return r < ' ' || r == 0x7f }) >= 0 {
		return nil
	}
	ref, err := url.Parse(raw)
	if err != nil || ref.User != nil || ref.Opaque != "" ||
		(ref.Scheme != "" && ref.Host == "") || (strings.HasPrefix(raw, "//") && ref.Host == "") {
		return nil
	}
	ref.Scheme = strings.ToLower(ref.Scheme)
	if base == nil {
		if ref.Scheme == "" {
			return nil
		}
	} else {
		ref = base.ResolveReference(ref)
	}
	if (ref.Scheme != "http" && ref.Scheme != "https") || !validBrowserAuthority(ref) {
		return nil
	}
	return ref
}

func validBrowserAuthority(u *url.URL) bool {
	host := u.Hostname()
	class := originHostClass(host)
	if class == "unknown" || strings.Contains(host, "%") ||
		(strings.HasPrefix(u.Host, "[") && class != "ip") {
		return false
	}
	if port := u.Port(); port != "" {
		_, err := strconv.ParseUint(port, 10, 16)
		return err == nil
	}
	return true
}
