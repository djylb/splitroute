// Package splitroute implements domain- and address-based packet interception.
package splitroute

import "errors"

// ErrInvalid identifies invalid configuration.
var ErrInvalid = errors.New("splitroute: invalid configuration")

// FieldError identifies an invalid configuration field.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string        { return "splitroute: " + e.Field + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error        { return e.Err }
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }
