package main

import (
	"crypto/ed25519"
	"encoding/json"
	"password-saver/internal/replicastore"
)

// JSON has no array-keyed maps. Persist an explicit bounded signer list;
// never stringify Go map keys or expose the secret context in Wails models.
type deviceSavedSigner struct {
	ID     [16]byte
	Public []byte
}
type deviceSavedContext struct {
	Binding              replicastore.ExchangeBinding
	Checkpoint, EpochKey []byte
	Signers              []deviceSavedSigner
}
type deviceConfigAlias deviceConfig

func (c deviceConfig) MarshalJSON() ([]byte, error) {
	var saved *deviceSavedContext
	if c.Confirmed != nil {
		saved = &deviceSavedContext{Binding: c.Confirmed.Binding, Checkpoint: c.Confirmed.Checkpoint, EpochKey: c.Confirmed.EpochKey}
		for id, public := range c.Confirmed.Signers {
			saved.Signers = append(saved.Signers, deviceSavedSigner{id, public})
		}
	}
	copy := deviceConfigAlias(c)
	copy.Format = "passwordsaver-windows-workspace"
	copy.Confirmed = nil
	return json.Marshal(struct {
		*deviceConfigAlias
		Confirmed *deviceSavedContext
	}{&copy, saved})
}
func (c *deviceConfig) UnmarshalJSON(data []byte) error {
	var saved *deviceSavedContext
	value := struct {
		*deviceConfigAlias
		Confirmed **deviceSavedContext
	}{(*deviceConfigAlias)(c), &saved}
	if err := json.Unmarshal(data, &value); err != nil {
		return err
	}
	if c.Format != "passwordsaver-windows-workspace" || c.Version != 1 || c.Fingerprint == [32]byte{} || (c.Role == "owner" && c.ID == [16]byte{}) || (saved != nil && c.ID == [16]byte{}) {
		return ErrVaultSelectionAmbiguous
	}
	c.Confirmed = nil
	if saved != nil {
		if len(saved.Signers) < 1 || len(saved.Signers) > 2 || len(saved.EpochKey) != 32 {
			return ErrVaultSelectionAmbiguous
		}
		signers := map[[16]byte]ed25519.PublicKey{}
		for _, p := range saved.Signers {
			if p.ID == [16]byte{} || len(p.Public) != ed25519.PublicKeySize || signers[p.ID] != nil {
				return ErrVaultSelectionAmbiguous
			}
			signers[p.ID] = p.Public
		}
		c.Confirmed = &replicastore.ExchangeContext{Binding: saved.Binding, Checkpoint: saved.Checkpoint, EpochKey: saved.EpochKey, Signers: signers}
		c.Confirmed.ValidateData = validateDeviceAccount
	}
	if len(c.Seed) != 32 || len(c.Exchange) != 32 || (c.Role == "owner" && len(c.Controller) != 32) || (c.Role == "recipient" && len(c.Controller) != 0) {
		return ErrVaultSelectionAmbiguous
	}
	return nil
}
