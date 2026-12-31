package email

import (
	"fmt"
	"reflect"
	"testing"
)

// fillAll makes every pointer non-nil and every slice length 1, and gives each
// string a unique value. It returns how many strings it set via n.
func fillAll(v reflect.Value, n *int) {
	switch v.Kind() {
	case reflect.String:
		v.SetString(fmt.Sprintf("f%d", *n))
		*n++
	case reflect.Ptr:
		if v.Type() == reflect.TypeFor[*Message]() {
			return // Attached: cleaned by its own Parse, and it would recurse forever
		}
		if v.IsNil() {
			v.Set(reflect.New(v.Type().Elem()))
		}
		fillAll(v.Elem(), n)
	case reflect.Slice: // []byte becomes one zero byte; harmless
		v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		fillAll(v.Index(0), n)
	case reflect.Struct:
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				fillAll(v.Field(i), n)
			}
		}
	}
}

// TestStringFieldsCoversEveryString fails if a string field is added to
// Message (or a nested struct) without being listed in stringFields, or if
// a field is listed twice. Every string gets a unique value, so a missed
// field and a duplicate can't cancel each other out in the count.
func TestStringFieldsCoversEveryString(t *testing.T) {
	var m Message
	n := 0
	fillAll(reflect.ValueOf(&m).Elem(), &n)

	got := map[string]bool{}
	for _, p := range m.stringFields() {
		if got[*p] {
			t.Errorf("stringFields lists %q twice", *p)
		}
		got[*p] = true
	}
	if len(got) != n {
		t.Fatalf("stringFields covers %d of %d string fields; a field was added without being listed", len(got), n)
	}
}
