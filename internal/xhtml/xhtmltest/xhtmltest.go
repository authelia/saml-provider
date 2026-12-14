// Package xhtmltest checks the pages that a test receives.
package xhtmltest

import (
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
)

const namespace = "http://www.w3.org/1999/xhtml"

// blockElements are the elements used here that XHTML 1.0 Strict allows as children of body and of form. Neither may hold
// text or an input.
var blockElements = []string{"div", "form", "p", "noscript", "script"}

// Check returns an error unless page is well-formed and follows the rules of XHTML 1.0 Strict that a page with a form is
// likely to break: the document type and the namespace, a title and a body, only blocks directly in the body and the
// form, and a type for each script. It isn't a validator, as it doesn't have the DTD.
func Check(page []byte) error {
	if !bytes.HasPrefix(page, []byte(`<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">`)) {
		return errors.New("the page doesn't have the document type of XHTML 1.0 Strict")
	}

	var path, seen []string

	decoder := xml.NewDecoder(bytes.NewReader(page))

	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}

		if err != nil {
			return fmt.Errorf("the page is not well-formed: %w", err)
		}

		parent := ""
		if len(path) != 0 {
			parent = path[len(path)-1]
		}

		switch token := token.(type) {
		case xml.StartElement:
			if err = checkElement(parent, token); err != nil {
				return err
			}

			path = append(path, token.Name.Local)
			seen = append(seen, strings.Join(path, "/"))
		case xml.EndElement:
			path = path[:len(path)-1]
		case xml.CharData:
			if (parent == "body" || parent == "form") && len(bytes.TrimSpace(token)) != 0 {
				return fmt.Errorf("there is text directly in %s", parent)
			}
		}
	}

	for _, required := range []string{"html/head/title", "html/body"} {
		if !slices.Contains(seen, required) {
			return fmt.Errorf("the page has no %s", required)
		}
	}

	return nil
}

func checkElement(parent string, element xml.StartElement) error {
	name := element.Name.Local

	if element.Name.Space != namespace {
		return fmt.Errorf("%s is not in the XHTML namespace", name)
	}

	if (parent == "body" || parent == "form") && !slices.Contains(blockElements, name) {
		return fmt.Errorf("%s is not allowed directly in %s", name, parent)
	}

	if name == "script" && !slices.ContainsFunc(element.Attr, func(attr xml.Attr) bool { return attr.Name.Local == "type" }) {
		return errors.New("a script has no type")
	}

	return nil
}
