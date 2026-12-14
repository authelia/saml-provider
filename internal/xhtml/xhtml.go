// Package xhtml holds the parts of a page that aren't its content, for the pages that post a SAML message.
package xhtml

// Head and Foot are what a page has before and after the content of its body. SAMLBind §3.5.4 requires the page to adhere
// to XHTML 1.0, whose strict document type this is.
//
// There is no XML declaration, as the page is sent as text/html, where it isn't a declaration but a comment.
const (
	Head = `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">` +
		`<html xmlns="http://www.w3.org/1999/xhtml"><head><title>Continue</title></head><body>`
	Foot = `</body></html>`
)

// Page returns the page with the content of body, which must be valid there.
func Page(body []byte) []byte {
	page := make([]byte, 0, len(Head)+len(body)+len(Foot))
	page = append(page, Head...)
	page = append(page, body...)

	return append(page, Foot...)
}
