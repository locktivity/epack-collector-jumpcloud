package jumpcloud

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/locktivity/epack/componentsdk"
)

// itemCheck names what a list item lacks that the collector needs, or ""
// when it has everything. It reads the item as JumpCloud sent it, so a
// field JumpCloud left out is told apart from one it sent as false, 0, or
// "".
type itemCheck func(item map[string]json.RawMessage) string

// requireFields checks that each field is present and not null. A field is
// a key, a path of keys such as "sso/type", or a list's items such as
// "mfaFactors/*/type".
func requireFields(fields ...string) itemCheck {
	return func(item map[string]json.RawMessage) string {
		for _, field := range fields {
			if !present(item, strings.Split(field, "/")) {
				return "lists an item with no " + field
			}
		}
		return ""
	}
}

// allOf runs each check in turn and returns the first problem.
func allOf(checks ...itemCheck) itemCheck {
	return func(item map[string]json.RawMessage) string {
		for _, check := range checks {
			if problem := check(item); problem != "" {
				return problem
			}
		}
		return ""
	}
}

// whenSet runs check on the object at key when the item sends one, and
// prefixes the problem with key.
func whenSet(key string, check itemCheck) itemCheck {
	return func(item map[string]json.RawMessage) string {
		raw, ok := item[key]
		if !ok || isNull(raw) {
			return ""
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(raw, &nested) != nil {
			return "lists an item whose " + key + " is not an object"
		}
		if problem := check(nested); problem != "" {
			return strings.Replace(problem, "with no ", "with no "+key+"/", 1)
		}
		return ""
	}
}

func present(item map[string]json.RawMessage, path []string) bool {
	raw, ok := item[path[0]]
	if !ok || isNull(raw) {
		return false
	}
	if len(path) == 1 {
		return true
	}
	if path[1] != "*" {
		var nested map[string]json.RawMessage
		return json.Unmarshal(raw, &nested) == nil && present(nested, path[1:])
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) != nil {
		return false
	}
	for _, entry := range list {
		if len(path) == 2 {
			if isNull(entry) {
				return false
			}
			continue
		}
		var nested map[string]json.RawMessage
		if json.Unmarshal(entry, &nested) != nil || !present(nested, path[2:]) {
			return false
		}
	}
	return true
}

func isNull(raw json.RawMessage) bool {
	return strings.TrimSpace(string(raw)) == "null"
}

// checkItems runs check on each item of one page of a list. A problem fails
// the read, with an error that names the call.
func checkItems(op string, resp *http.Response, page []json.RawMessage, check itemCheck) error {
	if check == nil {
		return nil
	}
	for _, raw := range page {
		var item map[string]json.RawMessage
		if err := json.Unmarshal(raw, &item); err != nil {
			return componentsdk.ResponseError(resp, invalidResponse(op, "lists an item that is not an object"))
		}
		if problem := check(item); problem != "" {
			return componentsdk.ResponseError(resp, invalidResponse(op, problem))
		}
	}
	return nil
}

// decodeItems checks each item of one page, then decodes it. Each item
// that embeds an Answer keeps the call it came from.
func decodeItems[T any](op string, resp *http.Response, page []json.RawMessage, check itemCheck) ([]T, error) {
	if err := checkItems(op, resp, page, check); err != nil {
		return nil, err
	}
	out := make([]T, 0, len(page))
	for _, raw := range page {
		var item T
		if err := json.Unmarshal(raw, &item); err != nil {
			return nil, componentsdk.ResponseError(resp, fmt.Errorf("%s: decoding the response: %w", op, err))
		}
		if a, ok := any(&item).(answered); ok {
			a.setAnswer(Answer{op: op, resp: resp})
		}
		out = append(out, item)
	}
	return out, nil
}

// Answer is the call a value came from. Its methods return errors that
// name the call, so the gap the collector records for the values an error
// leaves out names the call too.
type Answer struct {
	op   string
	resp *http.Response
}

// Missing returns the error for a field the answer left out.
func (a Answer) Missing(field string) error {
	return a.Wrap(invalidResponse(a.op, "has no "+field))
}

// Wrap returns err as an error about the answer, naming its call.
func (a Answer) Wrap(err error) error {
	return componentsdk.ResponseError(a.resp, err)
}

func (a *Answer) setAnswer(answer Answer) { *a = answer }

// answered is a value that keeps the call it came from.
type answered interface{ setAnswer(Answer) }

// The fields each list needs, beyond those whose absence has a meaning the
// collector reads, such as an application with no sso object.
var (
	checkSystemUser = allOf(
		requireFields("state", "account_locked", "enable_user_portal_multifactor"),
		whenSet("mfaEnrollment", requireFields("totpStatus", "webAuthnStatus", "pushStatus")),
	)
	checkApplication   = whenSet("sso", requireFields("type"))
	checkAdministrator = requireFields("enableMultiFactor", "totpEnrolled")
	checkSystem        = requireFields("_id", "active", "os")
	checkInsightRow    = requireFields("system_id", "collection_time")
	checkEvent         = requireFields("event_type")
)

// checkAuthPolicy needs a policy's type and whether it is disabled, whether
// each MFA obligation is required, each allowed factor's type, and a
// condition in each entry of its condition lists.
func checkAuthPolicy(item map[string]json.RawMessage) string {
	if problem := requireFields("disabled", "type")(item); problem != "" {
		return problem
	}
	obligations := whenSet("obligations", allOf(
		whenSet("mfa", requireFields("required")),
		eachWhenSet("mfaFactors", requireFields("type")),
	))
	if problem := whenSet("effect", obligations)(item); problem != "" {
		return problem
	}
	if raw, ok := item["conditions"]; ok && !isNull(raw) && !conditionsHold(raw) {
		return "lists a policy with an empty condition"
	}
	return ""
}

// eachWhenSet runs check on each entry of the list at key when the item
// sends one.
func eachWhenSet(key string, check itemCheck) itemCheck {
	return func(item map[string]json.RawMessage) string {
		raw, ok := item[key]
		if !ok || isNull(raw) {
			return ""
		}
		var list []json.RawMessage
		if json.Unmarshal(raw, &list) != nil {
			return "lists an item whose " + key + " is not a list"
		}
		for _, entry := range list {
			var nested map[string]json.RawMessage
			if json.Unmarshal(entry, &nested) != nil {
				return "lists an item with no " + key + "/*"
			}
			if problem := check(nested); problem != "" {
				return strings.Replace(problem, "with no ", "with no "+key+"/*/", 1)
			}
		}
		return ""
	}
}

// conditionsHold reports whether a policy's conditions object sends a value
// for each key it names, and whether each entry of its all and any lists,
// and its not, is a condition with a value. A condition with no value
// cannot be read as met or not met.
func conditionsHold(raw json.RawMessage) bool {
	var obj map[string]json.RawMessage
	if json.Unmarshal(raw, &obj) != nil {
		return false
	}
	for key, value := range obj {
		if isNull(value) {
			return false
		}
		switch key {
		case "all", "any":
			var entries []json.RawMessage
			if json.Unmarshal(value, &entries) != nil {
				return false
			}
			for _, entry := range entries {
				if !isCondition(entry) {
					return false
				}
			}
		case "not":
			if !isCondition(value) {
				return false
			}
		}
	}
	return true
}

// isCondition reports whether raw is a condition object that names at
// least one key, each with a value.
func isCondition(raw json.RawMessage) bool {
	var obj map[string]json.RawMessage
	return json.Unmarshal(raw, &obj) == nil && len(obj) > 0 && conditionsHold(raw)
}
