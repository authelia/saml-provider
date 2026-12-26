// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: BSD-2-Clause

package xmlutil

import (
	"fmt"

	"github.com/beevik/etree"

	"authelia.com/provider/saml/internal/dsig/etreeutils"
)

// FindChildren returns all the elements matching childNS/childTag that are direct children of parentEl.
func FindChildren(parentEl *etree.Element, childNS string, childTag string) ([]*etree.Element, error) {
	var (
		rv        []*etree.Element
		parentCtx *etreeutils.NSContext
	)

	for _, childEl := range parentEl.ChildElements() {
		if childEl.Tag != childTag {
			continue
		}

		// The context of parentEl is the same for every child, so it is built once, for the first that may match.
		if parentCtx == nil {
			ctx, err := etreeutils.NSBuildParentContext(parentEl)
			if err != nil {
				return nil, err
			}

			if ctx, err = ctx.SubContext(parentEl); err != nil {
				return nil, err
			}

			parentCtx = &ctx
		}

		ctx, err := parentCtx.SubContext(childEl)
		if err != nil {
			return nil, err
		}

		ns, err := ctx.LookupPrefix(childEl.Space)
		if err != nil {
			return nil, fmt.Errorf("[%s]:%s cannot find prefix %s: %v", childNS, childTag, childEl.Space, err)
		}

		if ns != childNS {
			continue
		}

		rv = append(rv, childEl)
	}

	return rv, nil
}

// FindOneChild finds the specified child element. Returns an error if the element doesn't exist.
func FindOneChild(parentEl *etree.Element, childNS string, childTag string) (*etree.Element, error) {
	children, err := FindChildren(parentEl, childNS, childTag)
	if err != nil {
		return nil, err
	}

	switch len(children) {
	case 0:
		return nil, fmt.Errorf("cannot find %s:%s element", childNS, childTag)
	case 1:
		return children[0], nil
	default:
		return nil, fmt.Errorf("expected exactly one %s:%s element", childNS, childTag)
	}
}
