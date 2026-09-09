package srp

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"fmt"
	"math/big"
)

var (
	// ErrInvalidProof is returned when the client proof does not verify.
	ErrInvalidProof = errors.New("invalid srp proof")
	// ErrInvalidPublicValue is returned when A or B is invalid.
	ErrInvalidPublicValue = errors.New("invalid SRP public value")
)

// ServerSession holds server-side SRP state between begin and finish.
type ServerSession struct {
	username string
	salt     string
	verifier *big.Int
	secret   *big.Int // b
	public   *big.Int // B
}

// BeginServer starts SRP with client public A and returns server public B.
func BeginServer(username, saltB64, verifierB64, clientPublicB64 string) (*ServerSession, string, error) {
	a, err := decodeInt(clientPublicB64)
	if err != nil {
		return nil, "", err
	}
	if err := validatePublic(a); err != nil {
		return nil, "", err
	}

	verifier, err := decodeInt(verifierB64)
	if err != nil {
		return nil, "", err
	}

	n, g, k := group()
	b, err := randomPrivate(n)
	if err != nil {
		return nil, "", err
	}
	gb := new(big.Int).Exp(g, b, n)
	kv := new(big.Int).Mul(k, verifier)
	kv.Mod(kv, n)
	bPub := new(big.Int).Add(kv, gb)
	bPub.Mod(bPub, n)
	if err := validatePublic(bPub); err != nil {
		return nil, "", err
	}

	return &ServerSession{
		username: username,
		salt:     saltB64,
		verifier: verifier,
		secret:   b,
		public:   bPub,
	}, encodeInt(bPub), nil
}

// VerifyClientProof validates M1 and returns M2 on success.
func (s *ServerSession) VerifyClientProof(clientPublicB64, clientProofB64 string) (string, error) {
	a, err := decodeInt(clientPublicB64)
	if err != nil {
		return "", err
	}
	if err := validatePublic(a); err != nil {
		return "", err
	}
	if s.public == nil || s.secret == nil {
		return "", fmt.Errorf("server session not started")
	}

	m1, err := decodeBytes(clientProofB64)
	if err != nil {
		return "", err
	}

	n, _, _ := group()
	u := hashToInt(append(pad(a), pad(s.public)...))
	vu := new(big.Int).Exp(s.verifier, u, n)
	base := new(big.Int).Mul(a, vu)
	base.Mod(base, n)
	sVal := new(big.Int).Exp(base, s.secret, n)
	k := sessionKey(sVal)
	expectedM1 := computeM1(s.username, s.salt, a, s.public, k)
	if subtle.ConstantTimeCompare(m1, expectedM1) != 1 {
		return "", ErrInvalidProof
	}
	m2 := computeM2(a, expectedM1, k)
	return encodeBytes(m2), nil
}

// ServerSecretB64 returns the encoded server ephemeral secret for persistence.
func (s *ServerSession) ServerSecretB64() string {
	if s.secret == nil {
		return ""
	}
	return encodeInt(s.secret)
}

// ServerPublicB64 returns the encoded server public value B.
func (s *ServerSession) ServerPublicB64() string {
	if s.public == nil {
		return ""
	}
	return encodeInt(s.public)
}

// RestoreServerSession rebuilds a session saved between begin and finish.
func RestoreServerSession(username, saltB64, verifierB64, serverSecretB64, serverPublicB64 string) (*ServerSession, error) {
	verifier, err := decodeInt(verifierB64)
	if err != nil {
		return nil, err
	}
	secret, err := decodeInt(serverSecretB64)
	if err != nil {
		return nil, err
	}
	public, err := decodeInt(serverPublicB64)
	if err != nil {
		return nil, err
	}
	return &ServerSession{
		username: username,
		salt:     saltB64,
		verifier: verifier,
		secret:   secret,
		public:   public,
	}, nil
}

// ClientEphemeral holds the client-side ephemeral key pair before salt is known.
type ClientEphemeral struct {
	secret *big.Int
	public *big.Int
}

// NewClientEphemeral generates client public A for login begin.
func NewClientEphemeral() (string, *ClientEphemeral, error) {
	n, g, _ := group()
	a, err := randomPrivate(n)
	if err != nil {
		return "", nil, err
	}
	aPub := new(big.Int).Exp(g, a, n)
	if err := validatePublic(aPub); err != nil {
		return "", nil, err
	}
	return encodeInt(aPub), &ClientEphemeral{secret: a, public: aPub}, nil
}

// ClientProof computes M1 once server public B and salt are known.
func (c *ClientEphemeral) ClientProof(username, password, saltB64, serverPublicB64 string) (string, error) {
	session := &ClientSession{
		username: username,
		password: password,
		secret:   c.secret,
		public:   c.public,
	}
	if err := session.SetServerPublic(serverPublicB64); err != nil {
		return "", err
	}
	salt, err := decodeBytes(saltB64)
	if err != nil {
		return "", err
	}
	session.salt = salt
	x, err := deriveX(password, salt)
	if err != nil {
		return "", err
	}
	session.x = x
	_, proof, err := session.ClientProof()
	if err != nil {
		return "", err
	}
	return proof, nil
}

// VerifyServerProof validates M2 from login finish.
func (c *ClientEphemeral) VerifyServerProof(username, password, saltB64, serverPublicB64, clientProofB64, serverProofB64 string) error {
	session := &ClientSession{
		username: username,
		password: password,
		secret:   c.secret,
		public:   c.public,
	}
	if err := session.SetServerPublic(serverPublicB64); err != nil {
		return err
	}
	salt, err := decodeBytes(saltB64)
	if err != nil {
		return err
	}
	session.salt = salt
	x, err := deriveX(password, salt)
	if err != nil {
		return err
	}
	session.x = x
	return session.VerifyServerProof(clientProofB64, serverProofB64)
}

// ClientSession holds client-side SRP state.
type ClientSession struct {
	username string
	password string
	salt     []byte
	x        *big.Int
	secret   *big.Int // a
	public   *big.Int // A
	server   *big.Int // B
}

// BeginClient starts the client session and returns client public A.
func BeginClient(username, password, saltB64 string) (*ClientSession, string, error) {
	salt, err := decodeBytes(saltB64)
	if err != nil {
		return nil, "", err
	}
	x, err := deriveX(password, salt)
	if err != nil {
		return nil, "", err
	}
	n, g, _ := group()
	a, err := randomPrivate(n)
	if err != nil {
		return nil, "", err
	}
	aPub := new(big.Int).Exp(g, a, n)
	if err := validatePublic(aPub); err != nil {
		return nil, "", err
	}
	return &ClientSession{
		username: username,
		password: password,
		salt:     salt,
		x:        x,
		secret:   a,
		public:   aPub,
	}, encodeInt(aPub), nil
}

// SetServerPublic stores B from the server begin response.
func (c *ClientSession) SetServerPublic(serverPublicB64 string) error {
	b, err := decodeInt(serverPublicB64)
	if err != nil {
		return err
	}
	if err := validatePublic(b); err != nil {
		return err
	}
	c.server = b
	return nil
}

// ClientProof computes M1 after the server public value is set.
func (c *ClientSession) ClientProof() (string, string, error) {
	if c.server == nil {
		return "", "", fmt.Errorf("server public value not set")
	}
	n, g, k := group()
	u := hashToInt(append(pad(c.public), pad(c.server)...))
	gx := new(big.Int).Exp(g, c.x, n)
	kgx := new(big.Int).Mul(k, gx)
	kgx.Mod(kgx, n)
	base := new(big.Int).Sub(c.server, kgx)
	base.Mod(base, n)
	exp := new(big.Int).Add(c.secret, new(big.Int).Mul(u, c.x))
	sVal := new(big.Int).Exp(base, exp, n)
	key := sessionKey(sVal)
	m1 := computeM1(c.username, encodeBytes(c.salt), c.public, c.server, key)
	return encodeInt(c.public), encodeBytes(m1), nil
}

// VerifyServerProof validates M2 from the finish response.
func (c *ClientSession) VerifyServerProof(clientProofB64, serverProofB64 string) error {
	if c.server == nil {
		return fmt.Errorf("server public value not set")
	}
	m1, err := decodeBytes(clientProofB64)
	if err != nil {
		return err
	}
	m2, err := decodeBytes(serverProofB64)
	if err != nil {
		return err
	}
	n, g, k := group()
	u := hashToInt(append(pad(c.public), pad(c.server)...))
	gx := new(big.Int).Exp(g, c.x, n)
	kgx := new(big.Int).Mul(k, gx)
	kgx.Mod(kgx, n)
	base := new(big.Int).Sub(c.server, kgx)
	base.Mod(base, n)
	exp := new(big.Int).Add(c.secret, new(big.Int).Mul(u, c.x))
	sVal := new(big.Int).Exp(base, exp, n)
	key := sessionKey(sVal)
	expectedM2 := computeM2(c.public, m1, key)
	if subtle.ConstantTimeCompare(m2, expectedM2) != 1 {
		return ErrInvalidProof
	}
	return nil
}

func randomPrivate(n *big.Int) (*big.Int, error) {
	for {
		b, err := rand.Int(rand.Reader, n)
		if err != nil {
			return nil, err
		}
		if b.Sign() > 0 {
			return b, nil
		}
	}
}

func validatePublic(v *big.Int) error {
	n, _, _ := group()
	if v.Sign() <= 0 || v.Cmp(n) >= 0 {
		return ErrInvalidPublicValue
	}
	return nil
}

func sessionKey(s *big.Int) []byte {
	return hashParts(pad(s))
}

func computeM1(username, saltB64 string, a, b *big.Int, k []byte) []byte {
	n, g, _ := group()
	hn := hashParts(pad(n))
	hg := hashParts(pad(g))
	xor := make([]byte, len(hn))
	for i := range hn {
		xor[i] = hn[i] ^ hg[i]
	}
	return hashParts(xor, hashParts([]byte(username)), mustDecodeSalt(saltB64), pad(a), pad(b), k)
}

func computeM2(a *big.Int, m1, k []byte) []byte {
	return hashParts(pad(a), m1, k)
}

func mustDecodeSalt(s string) []byte {
	b, err := decodeBytes(s)
	if err != nil {
		return []byte(s)
	}
	return b
}
