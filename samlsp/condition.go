// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package samlsp

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"strings"

	"github.com/beevik/etree"

	"authelia.com/provider/saml"
	"authelia.com/provider/saml/internal/dsig/etreeutils"
	"authelia.com/provider/saml/internal/samlcore"
	"authelia.com/provider/saml/internal/xmlutil"
)

// ExtensionCondition is a condition of an assertion that SAML itself doesn't define, such as a delegation restriction
// (SAML V2.0 Condition for Delegation Restriction §2). Config.ValidateCondition is given each.
type ExtensionCondition struct {
	// Assertion is the assertion that has the condition. It must not be changed.
	Assertion *saml.Assertion

	// Type is the type that the xsi:type of a saml:Condition names, which says what the condition is, as the element
	// has the same name for each. It is empty if the element has none, or one whose prefix isn't declared.
	//
	// It is also empty if the signature doesn't cover the declaration of the prefix, as anybody could then have changed
	// what the type is. Exclusive canonicalization leaves out a prefix that only a value uses, unless the identity
	// provider lists it in InclusiveNamespaces (Exclusive XML Canonicalization §4). The names in the Element, such as
	// those of its children, are always covered.
	Type xml.Name

	// Element is a copy of the condition, which declares the namespaces that it uses.
	Element *etree.Element
}

// checkConditions checks what is lost when the Conditions of assertionEl are parsed as those of assertion. An assertion
// with a condition that can't be evaluated or that isn't understood MUST be rejected (SAMLCore §2.5.1.1).
//
// A NotOnOrAfter that is empty would be the same as none, which is no expiry, but states no time. So would one of the year
// 1 that is the zero time, which has passed. A condition that SAML
// doesn't define would be left out, and is only understood if ValidateCondition says so.
func (sp *Provider) checkConditions(ctx context.Context, assertion *saml.Assertion, assertionEl *etree.Element) error {
	conditionsEls, err := xmlutil.FindChildren(assertionEl, xmlutil.SAMLAssertionNamespace, "Conditions")
	if err != nil {
		return responseFailure(saml.ErrMalformedRequest, err)
	}

	for _, conditionsEl := range conditionsEls {
		if attr := conditionsEl.SelectAttr("NotOnOrAfter"); attr != nil && xmlutil.TrimXMLSpace(attr.Value) == "" {
			return responseFailure(saml.ErrInvalidResponse, errors.New("assertion Conditions has an empty NotOnOrAfter"))
		} else if attr != nil && assertion.Conditions != nil && assertion.Conditions.NotOnOrAfter.IsZero() {
			return responseFailure(saml.ErrResponseExpired, errors.New("assertion Conditions is expired"))
		}

		for _, conditionEl := range conditionsEl.ChildElements() {
			if isSAMLCondition(conditionEl) {
				continue
			}

			if err = sp.checkExtensionCondition(ctx, assertion, conditionEl); err != nil {
				return err
			}
		}
	}

	return nil
}

// isSAMLCondition returns whether conditionEl is one of the conditions that saml.Conditions has.
func isSAMLCondition(conditionEl *etree.Element) bool {
	switch conditionEl.Tag {
	case "AudienceRestriction", "OneTimeUse", "ProxyRestriction":
		return conditionEl.NamespaceURI() == xmlutil.SAMLAssertionNamespace
	default:
		return false
	}
}

// checkExtensionCondition returns an error unless ValidateCondition accepts conditionEl.
func (sp *Provider) checkExtensionCondition(ctx context.Context, assertion *saml.Assertion, conditionEl *etree.Element) error {
	namespaces, err := etreeutils.NSBuildParentContext(conditionEl)
	if err != nil {
		return responseFailure(saml.ErrMalformedRequest, err)
	}

	if namespaces, err = namespaces.SubContext(conditionEl); err != nil {
		return responseFailure(saml.ErrMalformedRequest, err)
	}

	conditionType := schemaType(namespaces, conditionEl)

	validate := sp.Config.GetValidateCondition(ctx)
	if validate == nil {
		return responseFailure(saml.ErrInvalidResponse, fmt.Errorf("the assertion has a condition that is not understood (element %q in namespace %q, type %q in namespace %q)",
			samlcore.UntrustedValue(conditionEl.Tag), samlcore.UntrustedValue(conditionEl.NamespaceURI()), samlcore.UntrustedValue(conditionType.Local), samlcore.UntrustedValue(conditionType.Space)))
	}

	element, err := etreeutils.NSDetatch(namespaces.WithoutLimit(), conditionEl)
	if err != nil {
		return responseFailure(saml.ErrMalformedRequest, err)
	}

	if err = validate(ctx, ExtensionCondition{Assertion: assertion, Type: conditionType, Element: element}); err != nil {
		return responseFailure(saml.ErrInvalidResponse, fmt.Errorf("condition validation failed: %w", err))
	}

	return nil
}

// schemaType returns the type that the xsi:type of el names, with namespaces those that are declared at el, or the zero
// name if there is none or its prefix isn't declared.
func schemaType(namespaces etreeutils.NSContext, el *etree.Element) xml.Name {
	for _, attr := range el.Attr {
		if attr.Key != "type" || attr.Space == "" {
			continue
		}

		if space, err := namespaces.LookupPrefix(attr.Space); err != nil || space != xmlutil.XSINamespace {
			continue
		}

		prefix, local, prefixed := strings.Cut(xmlutil.TrimXMLSpace(attr.Value), ":")
		if !prefixed {
			prefix, local = "", prefix
		}

		space, err := namespaces.LookupPrefix(prefix)
		if err != nil {
			return xml.Name{}
		}

		// Without a default namespace the context has that of XML for it.
		if prefix == "" && space == etreeutils.XMLNamespace {
			space = ""
		}

		return xml.Name{Space: space, Local: local}
	}

	return xml.Name{}
}
