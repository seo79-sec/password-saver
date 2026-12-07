package syncpair

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"password-saver/internal/syncwire"
)

func TestReconnectCheckpointAuthentication(t *testing.T) {
	membership, removed, fingerprint, keys, peer := removalCheckpointTestSpace(t)
	t.Cleanup(keys.Close)
	m, err := VerifySignedMembership(membership, fingerprint)
	checkRemovalCheckpointError(t, err)
	h := m.Header
	epochKey := bytes.Repeat([]byte{7}, 32)
	checkpoint, err := syncwire.NewReceiver(h.SpaceID, h.Epoch, epochKey, nil).MarshalCheckpoint()
	checkRemovalCheckpointError(t, err)
	wire, err := SealReconnectCheckpoint(checkpoint, membership, fingerprint, h.OwnerID, 3, epochKey, keys.device.signing)
	checkRemovalCheckpointError(t, err)
	header, got, err := OpenReconnectCheckpoint(wire, membership, fingerprint, epochKey)
	checkRemovalCheckpointError(t, err)
	defer clear(got)
	if !bytes.Equal(checkpoint, got) || header.Cursor != 3 || header.SenderID != h.OwnerID || header.CheckpointHash != sha256.Sum256(checkpoint) {
		t.Fatal("lost signed checkpoint fields")
	}
	peerWire, err := SealReconnectCheckpoint(checkpoint, membership, fingerprint, h.Members[1].DeviceID, 3, epochKey, peer.signing)
	checkRemovalCheckpointError(t, err)
	_, peerPlain, err := OpenReconnectCheckpoint(peerWire, membership, fingerprint, epochKey)
	checkRemovalCheckpointError(t, err)
	clear(peerPlain)
	if _, plain, err := OpenReconnectCheckpoint(peerWire, removed, fingerprint, epochKey); err == nil || plain != nil {
		t.Fatal("accepted old membership after revocation")
	}
	var original signedReconnectCheckpoint
	checkRemovalCheckpointError(t, decodeCanonicalPairing(wire, &original))
	foreign := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, 32))
	defer clear(foreign)
	for _, test := range []struct {
		name   string
		change func(*signedReconnectCheckpoint)
		resign ed25519.PrivateKey
	}{
		{"snapshot byte", func(e *signedReconnectCheckpoint) { e.Ciphertext[15] ^= 1 }, nil},
		{"cursor", func(e *signedReconnectCheckpoint) { e.Header.Cursor++ }, nil},
		{"space", func(e *signedReconnectCheckpoint) { e.Header.SpaceID[0] ^= 1 }, nil},
		{"epoch", func(e *signedReconnectCheckpoint) { e.Header.Epoch++ }, nil},
		{"membership", func(e *signedReconnectCheckpoint) { e.Header.MembershipHash[0] ^= 1 }, nil},
		{"sender", func(e *signedReconnectCheckpoint) { e.Header.SenderID = h.Members[1].DeviceID }, nil},
		{"snapshot hash", func(e *signedReconnectCheckpoint) { e.Header.CheckpointHash[0] ^= 1 }, nil},
		{"signature", func(e *signedReconnectCheckpoint) { e.Signature[0] ^= 1 }, nil},
		{"foreign key", func(e *signedReconnectCheckpoint) {}, foreign},
		{"revoked key with owner ID", func(e *signedReconnectCheckpoint) {}, peer.signing},
		{"version", func(e *signedReconnectCheckpoint) { e.Header.Version++ }, keys.device.signing},
		{"cursor bound", func(e *signedReconnectCheckpoint) { e.Header.Cursor = MaxReconnectCursor + 1 }, keys.device.signing},
		{"unknown sender", func(e *signedReconnectCheckpoint) { e.Header.SenderID = [16]byte{99} }, foreign},
	} {
		t.Run(test.name, func(t *testing.T) {
			e := original
			e.Ciphertext = bytes.Clone(original.Ciphertext)
			test.change(&e)
			if test.resign != nil {
				input, err := e.signatureInput()
				checkRemovalCheckpointError(t, err)
				e.Signature = [64]byte(ed25519.Sign(test.resign, input))
			}
			data, err := encMode.Marshal(e)
			checkRemovalCheckpointError(t, err)
			if header, plain, err := OpenReconnectCheckpoint(data, membership, fingerprint, epochKey); err == nil || header != (ReconnectCheckpointHeader{}) || plain != nil {
				t.Fatalf("accepted mutation: %v", err)
			}
		})
	}
	// An actual removed member signs a fresh-epoch file, with matching binding,
	// valid AEAD and a valid checkpoint. Only current membership excludes it.
	next, err := VerifySignedMembership(removed, fingerprint)
	checkRemovalCheckpointError(t, err)
	newPlain, err := syncwire.NewReceiver(h.SpaceID, next.Header.Epoch, epochKey, nil).MarshalCheckpoint()
	checkRemovalCheckpointError(t, err)
	revoked := original
	revoked.Header.Epoch = next.Header.Epoch
	revoked.Header.MembershipHash = sha256.Sum256(removed)
	revoked.Header.SenderID = h.Members[1].DeviceID
	revoked.Header.CheckpointHash = sha256.Sum256(newPlain)
	reconnectTestEncrypt(t, &revoked, newPlain, epochKey, peer.signing)
	revokedWire, err := encMode.Marshal(revoked)
	checkRemovalCheckpointError(t, err)
	if _, plain, err := OpenReconnectCheckpoint(revokedWire, removed, fingerprint, epochKey); err == nil || plain != nil {
		t.Fatal("accepted removed signer in current epoch")
	}
	// A correctly signed and encrypted file must still hash its exact plaintext.
	badHash := original
	badHash.Header.CheckpointHash[0] ^= 1
	reconnectTestEncrypt(t, &badHash, checkpoint, epochKey, keys.device.signing)
	badWire, err := encMode.Marshal(badHash)
	checkRemovalCheckpointError(t, err)
	if _, plain, err := OpenReconnectCheckpoint(badWire, membership, fingerprint, epochKey); err == nil || plain != nil {
		t.Fatal("accepted incorrect plaintext digest")
	}
	wrongEpoch := original
	wrongEpoch.Header.CheckpointHash = sha256.Sum256(newPlain)
	reconnectTestEncrypt(t, &wrongEpoch, newPlain, epochKey, keys.device.signing)
	badWire, err = encMode.Marshal(wrongEpoch)
	checkRemovalCheckpointError(t, err)
	if _, plain, err := OpenReconnectCheckpoint(badWire, membership, fingerprint, epochKey); err == nil || plain != nil {
		t.Fatal("accepted checkpoint from another epoch")
	}
	for name, data := range map[string][]byte{
		"truncated": wire[:len(wire)-1], "trailing": append(bytes.Clone(wire), 0), "oversized": make([]byte, MaxReconnectCheckpointSize+1),
		"noncanonical": append([]byte{0x98, 3}, wire[1:]...), "indefinite": append(append([]byte{0x9f}, wire[1:]...), 0xff),
		"map": {0xa0}, "extra field": append([]byte{0x84}, append(wire[1:], 0)...),
	} {
		t.Run(name, func(t *testing.T) {
			if _, plain, err := OpenReconnectCheckpoint(data, membership, fingerprint, epochKey); err == nil || plain != nil {
				t.Fatal("accepted malformed file")
			}
		})
	}
	if _, plain, err := OpenReconnectCheckpoint(wire, membership, fingerprint, bytes.Repeat([]byte{8}, 32)); err == nil || plain != nil {
		t.Fatal("accepted wrong epoch key")
	}
	for _, key := range []ed25519.PrivateKey{nil, foreign, peer.signing} {
		if data, err := SealReconnectCheckpoint(checkpoint, membership, fingerprint, h.OwnerID, 0, epochKey, key); err == nil || data != nil {
			t.Fatal("signed with mismatched private key")
		}
	}
}

func reconnectTestEncrypt(t *testing.T, e *signedReconnectCheckpoint, plain, key []byte, signer ed25519.PrivateKey) {
	t.Helper()
	aad, err := encMode.Marshal(e.Header)
	checkRemovalCheckpointError(t, err)
	gcm, err := reconnectCheckpointAEAD(key)
	checkRemovalCheckpointError(t, err)
	e.Ciphertext = gcm.Seal(nil, nil, plain, aad)
	input, err := e.signatureInput()
	checkRemovalCheckpointError(t, err)
	e.Signature = [64]byte(ed25519.Sign(signer, input))
}

func TestReconnectCheckpointSignatureVector(t *testing.T) {
	e := signedReconnectCheckpoint{Header: ReconnectCheckpointHeader{Version: 1, SpaceID: [16]byte{1}, Epoch: 2,
		MembershipHash: [32]byte{3}, SenderID: [16]byte{4}, Cursor: 5, CheckpointHash: [32]byte{6}}, Ciphertext: []byte{7, 8}}
	input, err := e.signatureInput()
	checkRemovalCheckpointError(t, err)
	// A fixed header/ciphertext vector keeps the signing representation stable;
	// encryption itself deliberately uses a random nonce.
	want := hex.EncodeToString([]byte("PasswordSaver/sync/reconnect/checkpoint/sign/v1")) + "8287015001000000000000000000000000000000025820030000000000000000000000000000000000000000000000000000000000000050040000000000000000000000000000000558200600000000000000000000000000000000000000000000000000000000000000420708"
	if hex.EncodeToString(input) != want {
		t.Fatalf("signature input changed: %x", input)
	}
}
