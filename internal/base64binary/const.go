package base64binary

import "strings"

// whiteSpaceRemover removes what XML 1.0 §2.3 has as white space.
var whiteSpaceRemover = strings.NewReplacer(" ", "", "\t", "", "\r", "", "\n", "")
