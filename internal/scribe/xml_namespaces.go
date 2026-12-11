package scribe

import "encoding/xml"

// encoding/xml leaves an undeclared prefix in Name.Space without an error.
// Validate the raw prefixes first, then let its token decoder expand names
// and check nesting. Inner elements may redeclare a prefix.
type xmlNamespaceTokens struct {
	decoder  *xml.Decoder
	prefixes map[string]int
	levels   [][]string
}

func (r *xmlNamespaceTokens) Token() (xml.Token, error) {
	token, err := r.decoder.RawToken()
	if err != nil {
		return nil, err
	}
	switch tag := token.(type) {
	case xml.StartElement:
		var local []string
		for _, attr := range tag.Attr {
			name := attr.Name
			if name.Space == "xmlns" || name == (xml.Name{Local: "xmlns"}) {
				prefix := ""
				if name.Space == "xmlns" {
					prefix = name.Local
				}
				const xmlURI = "http://www.w3.org/XML/1998/namespace"
				const xmlnsURI = "http://www.w3.org/2000/xmlns/"
				if prefix == "xmlns" || attr.Value == xmlnsURI || (prefix == "xml") != (attr.Value == xmlURI) ||
					(prefix != "" && attr.Value == "") {
					return nil, errXMLReportXML
				}
				if prefix != "" {
					r.prefixes[prefix]++
					local = append(local, prefix)
				}
			}
		}
		if tag.Name.Space != "" && r.prefixes[tag.Name.Space] == 0 {
			return nil, errXMLReportXML
		}
		for _, attr := range tag.Attr {
			prefix := attr.Name.Space
			if prefix != "" && prefix != "xmlns" && r.prefixes[prefix] == 0 {
				return nil, errXMLReportXML
			}
		}
		r.levels = append(r.levels, local)
	case xml.EndElement:
		if len(r.levels) == 0 {
			return nil, errXMLReportXML
		}
		last := len(r.levels) - 1
		for _, prefix := range r.levels[last] {
			r.prefixes[prefix]--
			if r.prefixes[prefix] == 0 {
				delete(r.prefixes, prefix)
			}
		}
		r.levels = r.levels[:last]
	}
	return token, nil
}
