// Package splitroute implements domain- and address-based packet interception.
package splitroute

import (
	"errors"
	"strings"
)

// ErrInvalid identifies invalid configuration.
var ErrInvalid = errors.New("splitroute: invalid configuration")

// FieldError identifies an invalid configuration field.
type FieldError struct {
	Err   error
	Field string
}

func (e *FieldError) Error() string        { return "splitroute: " + e.Field + ": " + e.Err.Error() }
func (e *FieldError) Unwrap() error        { return e.Err }
func (e *FieldError) Is(target error) bool { return target == ErrInvalid }

// ErrClosed reports an operation that requires an open engine.
var ErrClosed = errors.New("splitroute: closed")

// Errors contains the configuration errors found in one validation pass.
type Errors []*FieldError

func (es Errors) Error() string {
	var b strings.Builder
	b.WriteString("splitroute: ")
	for i, e := range es {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(e.Field)
		b.WriteString(": ")
		b.WriteString(e.Err.Error())
	}
	return b.String()
}

func (es Errors) Unwrap() []error {
	out := make([]error, len(es))
	for i, e := range es {
		out[i] = e
	}
	return out
}

func (es Errors) Is(target error) bool { return len(es) != 0 && target == ErrInvalid }
