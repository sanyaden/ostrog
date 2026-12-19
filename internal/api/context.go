package api

import (
	"context"
	"net/http"

	"github.com/sanyaden/ostrog/internal/model"
)

func withPrincipal(r *http.Request, p model.Principal) context.Context {
	return context.WithValue(r.Context(), ctxKey{}, p)
}

func principalFrom(r *http.Request) (model.Principal, bool) {
	p, ok := r.Context().Value(ctxKey{}).(model.Principal)
	return p, ok
}
