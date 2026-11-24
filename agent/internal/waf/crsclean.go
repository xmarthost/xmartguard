package waf

import (
	"strings"

	"github.com/xmarthost/xmartguard/agent/internal/store"
	"github.com/xmarthost/xmartguard/agent/internal/version"
)

// kvCRSRefused holds the OWASP CRS version the self-test saw refuse a
// normal page request on this server (selftest.go CleanRefused), with the
// agent version that saw it. That release is left out until the portal
// sends another version or the agent is updated (a newer agent may set it
// up correctly, so it is tried again).
const kvCRSRefused = "waf_crs_refused"

func (m *Manager) crsRefused() string {
	if m.DB == nil {
		return ""
	}
	crs, agent, ok := strings.Cut(store.GetKV(m.DB, kvCRSRefused), "@")
	if !ok || agent != version.Version {
		return ""
	}
	return crs
}

func (m *Manager) setCRSRefused(crs string) {
	if m.DB != nil {
		_ = store.SetKV(m.DB, kvCRSRefused, crs+"@"+version.Version)
	}
}
