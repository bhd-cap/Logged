package directory

import "context"

// The collector checks sign-ins for the cloud: the server hands it an
// AuthRequest on a long-poll, the collector binds to a domain controller and
// posts back an AuthResult. The password is held in memory only, for the
// seconds a sign-in takes, and never written down by either side.

// AuthRequest is a sign-in the cloud asks a collector to check.
type AuthRequest struct {
	ID       string `json:"id"`
	Config   Config `json:"config"`
	Username string `json:"username"`
	Password string `json:"password"`
}

// AuthResult is the collector's answer.
type AuthResult struct {
	ID      string `json:"id"`
	OK      bool   `json:"ok"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
	User    *User  `json:"user,omitempty"`
}

// Check runs a request and returns the result to send back.
func Check(ctx context.Context, req AuthRequest) AuthResult {
	u, err := Authenticate(ctx, req.Config, req.Username, req.Password)
	if err != nil {
		code := "unavailable"
		if ae, ok := err.(*AuthError); ok {
			code = ae.Code
		}
		return AuthResult{ID: req.ID, Code: code, Message: err.Error()}
	}
	return AuthResult{ID: req.ID, OK: true, User: u}
}
