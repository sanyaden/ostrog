package changereq

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/sanyaden/ostrog/internal/authz"
	"github.com/sanyaden/ostrog/internal/changerules"
	"github.com/sanyaden/ostrog/internal/model"
	"github.com/sanyaden/ostrog/internal/tags"
)

// Saved is what became of a change a person asked for directly.
type Saved struct {
	// Changed says that at least one field was changed at once.
	Changed bool `json:"changed"`
	// Waiting lists the requests opened for the fields that wait for approval.
	Waiting []Request `json:"waiting,omitempty"`
}

// wait opens a request for a field whose change the rules make wait.
func (s *Service) wait(ctx context.Context, p model.Principal, res model.Resource, field string, value *string, d changerules.Decision) (Request, error) {
	r := Request{Object: res.Name, Field: field, Value: value, Base: valueOf(res, field), Requester: p.Ref(),
		Assignee: s.assignee(res.Name, d.Approver), Approver: d.Approver, SelfApproval: d.SelfApproval, Rule: d.Rule}
	if err := s.insert(ctx, &r); err != nil {
		return Request{}, err
	}
	r.Current, r.MayWithdraw = r.Base, true
	s.record("request.file", p, res.Name, "allow", "request "+strconv.FormatInt(r.ID, 10)+": "+field+" waits for "+d.Approver+", rule "+d.Rule)
	return r, nil
}

func (s *Service) refuse(p model.Principal, object, action, field, rule string) error {
	s.record(action, p, object, "deny", field+": rule "+rule)
	return fmt.Errorf("%w (rule %s)", ErrRefused, rule)
}

// Edit changes an object's description and tags on behalf of p, who must hold MODIFY on
// it. A nil comment or nil tags leaves that part as it is. The change rules decide for
// each field that differs whether it changes at once or waits; if they refuse any field,
// nothing is changed.
func (s *Service) Edit(ctx context.Context, p model.Principal, object string, comment *string, newTags map[string]string) (Saved, error) {
	if ok, _ := s.Authz.MayEdit(p, object); !ok {
		return Saved{}, authz.ErrForbidden
	}
	res, _ := s.Authz.Objects.Get(object)
	if newTags != nil {
		if err := s.Authz.Objects.ValidateTags(newTags); err != nil {
			return Saved{}, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
	}
	if comment != nil && len(*comment) > tags.MaxDescription {
		return Saved{}, fmt.Errorf("%w: a description is at most %d characters", ErrInvalid, tags.MaxDescription)
	}
	// The fields that differ, each with its proposed value (nil removes it).
	type field struct {
		name  string
		value *string
	}
	var fields []field
	if comment != nil && *comment != res.Comment {
		f := field{name: tags.FieldDescription}
		if *comment != "" {
			f.value = comment
		}
		fields = append(fields, f)
	}
	if newTags != nil {
		keys := map[string]bool{}
		for k := range res.Tags {
			keys[k] = true
		}
		for k := range newTags {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		for _, k := range sorted {
			old, had := res.Tags[k]
			now, has := newTags[k]
			if had == has && old == now {
				continue
			}
			f := field{name: tags.FieldTagPrefix + k}
			if has {
				f.value = &now
			}
			fields = append(fields, f)
		}
	}
	if len(fields) == 0 {
		return Saved{}, nil
	}
	decisions := make([]changerules.Decision, len(fields))
	for i, f := range fields {
		decisions[i] = s.Decide(p, res, actionOf(f.name))
		if decisions[i].Outcome == changerules.Refuse {
			return Saved{}, s.refuse(p, object, "object.edit_refused", f.name, decisions[i].Rule)
		}
	}
	// What applies at once goes in as one change, so it makes one version.
	var now *string
	nowTags := map[string]string{}
	for k, v := range res.Tags {
		nowTags[k] = v
	}
	var rules []string
	named := map[string]bool{}
	var out Saved
	for i, f := range fields {
		if decisions[i].Outcome != changerules.Apply {
			continue
		}
		if !named[decisions[i].Rule] {
			named[decisions[i].Rule] = true
			rules = append(rules, decisions[i].Rule)
		}
		if f.name == tags.FieldDescription {
			now = comment
			continue
		}
		key := strings.TrimPrefix(f.name, tags.FieldTagPrefix)
		delete(nowTags, key)
		if f.value != nil {
			nowTags[key] = *f.value
		}
	}
	if len(rules) > 0 {
		changed, err := s.Authz.Objects.EditNoted(p, "", "rule "+strings.Join(rules, ", "), object, now, nowTags)
		if err != nil {
			return Saved{}, err
		}
		out.Changed = changed
	}
	for i, f := range fields {
		if decisions[i].Outcome != changerules.Wait {
			continue
		}
		r, err := s.wait(ctx, p, res, f.name, f.value, decisions[i])
		if err != nil {
			return out, err
		}
		out.Waiting = append(out.Waiting, r)
	}
	return out, nil
}

// SetClass changes an object's data class on behalf of p, who must hold MODIFY on it.
// Lowering waits for security whatever the rules say, unless they refuse it;
// for a raise the rules decide whether it applies at once or waits.
func (s *Service) SetClass(ctx context.Context, p model.Principal, object, class string) (Saved, error) {
	if ok, _ := s.Authz.MayChangeClass(p, object); !ok {
		return Saved{}, authz.ErrForbidden
	}
	res, _ := s.Authz.Objects.Get(object)
	if err := s.Authz.Objects.CheckClass(object, class); err != nil {
		return Saved{}, err
	}
	if class == res.DataClass {
		return Saved{}, nil
	}
	if !s.Authz.Objects.Raises(object, class) {
		d := s.Decide(p, res, changerules.ActionClassLower)
		if d.Outcome == changerules.Refuse {
			return Saved{}, s.refuse(p, object, "object.class_change_refused", tags.FieldClass, d.Rule)
		}
		if p.InGroup(s.Authz.Objects.SecurityGroup()) {
			// One member of the security group lowers a class alone and at once.
			_, err := s.Authz.Objects.SetClassNoted(p, "", "rule "+d.Rule, object, class)
			return Saved{Changed: err == nil}, err
		}
		// Anyone else waits for security, whatever the rule names: the request is
		// stored, so it survives a restart, and nobody decides their own.
		d.Outcome, d.Approver, d.SelfApproval = changerules.Wait, changerules.ApproverSecurity, false
		r, err := s.wait(ctx, p, res, tags.FieldClass, &class, d)
		if err != nil {
			return Saved{}, err
		}
		return Saved{Waiting: []Request{r}}, nil
	}
	switch d := s.Decide(p, res, changerules.ActionClassRaise); d.Outcome {
	case changerules.Refuse:
		return Saved{}, s.refuse(p, object, "object.class_change_refused", tags.FieldClass, d.Rule)
	case changerules.Wait:
		r, err := s.wait(ctx, p, res, tags.FieldClass, &class, d)
		if err != nil {
			return Saved{}, err
		}
		return Saved{Waiting: []Request{r}}, nil
	default:
		_, err := s.Authz.Objects.SetClassNoted(p, "", "rule "+d.Rule, object, class)
		return Saved{Changed: err == nil}, err
	}
}

// DescribeColumn changes the description of one column on behalf of p, who must hold
// MODIFY on the object. The change rules treat it as a change of description.
func (s *Service) DescribeColumn(ctx context.Context, p model.Principal, object, column, text string) (Saved, error) {
	if ok, _ := s.Authz.MayEdit(p, object); !ok {
		return Saved{}, authz.ErrForbidden
	}
	res, _ := s.Authz.Objects.Get(object)
	field := tags.FieldColumnPrefix + column
	switch {
	case !hasColumn(res, column):
		return Saved{}, fmt.Errorf("%w: %w", ErrInvalid, tags.ErrNoColumn)
	case len(text) > tags.MaxDescription:
		return Saved{}, fmt.Errorf("%w: a description is at most %d characters", ErrInvalid, tags.MaxDescription)
	}
	var value *string
	if text != "" {
		value = &text
	}
	if same(valueOf(res, field), value) {
		return Saved{}, nil
	}
	switch d := s.Decide(p, res, changerules.ActionDescription); d.Outcome {
	case changerules.Refuse:
		return Saved{}, s.refuse(p, object, "object.edit_refused", field, d.Rule)
	case changerules.Wait:
		r, err := s.wait(ctx, p, res, field, value, d)
		if err != nil {
			return Saved{}, err
		}
		return Saved{Waiting: []Request{r}}, nil
	default:
		changed, err := s.Authz.Objects.DescribeColumn(p, "", "rule "+d.Rule, object, column, text)
		return Saved{Changed: changed}, err
	}
}

// Preview says what Edit or DescribeColumn would do with a new description, without
// doing it: "same", "apply", "wait" (with the approver) or "refuse", or an error for a
// change that is not allowed or not valid. column is empty for the object's own description.
func (s *Service) Preview(p model.Principal, object, column, text string) (outcome, approver string, err error) {
	if ok, _ := s.Authz.MayEdit(p, object); !ok {
		return "", "", authz.ErrForbidden
	}
	res, _ := s.Authz.Objects.Get(object)
	field := tags.FieldDescription
	if column != "" {
		if !hasColumn(res, column) {
			return "", "", fmt.Errorf("%w: %w", ErrInvalid, tags.ErrNoColumn)
		}
		field = tags.FieldColumnPrefix + column
	}
	if len(text) > tags.MaxDescription {
		return "", "", fmt.Errorf("%w: a description is at most %d characters", ErrInvalid, tags.MaxDescription)
	}
	var value *string
	if text != "" {
		value = &text
	}
	if same(valueOf(res, field), value) {
		return "same", "", nil
	}
	d := s.Decide(p, res, changerules.ActionDescription)
	return d.Outcome, d.Approver, nil
}
