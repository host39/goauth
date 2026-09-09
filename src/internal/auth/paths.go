package auth

// APIPrefix is the HTTP mount path for all auth API routes.
const APIPrefix = "/api/v1/auth"

// APIPath returns the full path for a route under APIPrefix.
// subpath must start with '/' (for example "/login").
func APIPath(subpath string) string {
	return APIPrefix + subpath
}
