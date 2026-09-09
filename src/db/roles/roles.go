package roles

// Role string values stored on users (must match SQL CHECK in migrations).
const (
	User          = "user"
	Manager       = "manager"
	Administrator = "administrator"
)

// Valid reports whether role is one of the known role values.
func Valid(role string) bool {
	switch role {
	case User, Manager, Administrator:
		return true
	default:
		return false
	}
}
