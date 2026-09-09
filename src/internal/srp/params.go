package srp

import (
	"crypto/sha256"
	"math/big"
	"sync"
)

// GroupName identifies the SRP group exposed to clients.
const GroupName = "2048"

var (
	groupOnce sync.Once
	groupN    *big.Int
	groupG    *big.Int
	groupK    *big.Int
)

// rfc5054Group14N is the 2048-bit MODP group from RFC 3526 section 3 (a.k.a. group 14).
const rfc5054Group14N = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
	"29024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B" +
	"302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6" +
	"B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
	"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD96" +
	"1C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C" +
	"32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
	"DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68" +
	"FFFFFFFFFFFFFFFF"

func group() (*big.Int, *big.Int, *big.Int) {
	groupOnce.Do(func() {
		groupN, _ = new(big.Int).SetString(rfc5054Group14N, 16)
		groupG = big.NewInt(2)
		groupK = computeK(groupN, groupG)
	})
	return groupN, groupG, groupK
}

func computeK(n, g *big.Int) *big.Int {
	return hashToInt(append(pad(n), pad(g)...))
}

func hashToInt(data []byte) *big.Int {
	h := sha256.Sum256(data)
	return new(big.Int).SetBytes(h[:])
}

func pad(n *big.Int) []byte {
	nBytes := (n.BitLen() + 7) / 8
	out := make([]byte, nBytes)
	n.FillBytes(out)
	return out
}
