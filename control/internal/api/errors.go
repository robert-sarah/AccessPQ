package api

import "errors"

// errInvalidNumber is returned when a query parameter is not a number.
var errInvalidNumber = errors.New("the value must be a positive integer")
