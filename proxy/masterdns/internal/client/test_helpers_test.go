package client

import (
	"testing"
	"time"

	"github.com/xtls/xray-core/proxy/masterdns/internal/config"
	"github.com/xtls/xray-core/proxy/masterdns/internal/security"
)

func buildTestClientWithResolvers(cfg config.ClientConfig, keys ...string) *Client {
	cfg.AutoSaveRankedResolvers = false
	c := New(cfg, nil, nil)
	c.active_streams = make(map[uint16]*Stream_client)

	connections := make([]Connection, 0, len(keys))
	ptrs := make([]*Connection, 0, len(keys))
	for i, key := range keys {
		conn := Connection{
			Key:           key,
			Domain:        key + ".example.com",
			Resolver:      "127.0.0.1",
			ResolverPort:  5300 + i,
			ResolverLabel: "127.0.0.1:" + string(rune('0'+i)),
		}
		connections = append(connections, conn)
	}
	for i := range connections {
		ptrs = append(ptrs, &connections[i])
	}
	c.balancer.SetConnections(ptrs)
	for _, key := range keys {
		c.balancer.SetConnectionMTU(key, 120, 180, 220)
		c.balancer.SetConnectionValidity(key, true)
	}
	return c
}

func waitForResolverHealthCondition(t *testing.T, timeout time.Duration, cond func() bool, message string) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}

	if cond() {
		return
	}
	t.Fatal(message)
}

// TAPTAP-FORK: moved verbatim from fast_start_test.go, which was not
// vendored (it imports the server-only udpserver package); other
// vendored tests use this helper.
func createTestFastStartClient(t *testing.T, cfg config.ClientConfig) *Client {
	t.Helper()
	cfg.AutoSaveRankedResolvers = false
	codec, err := security.NewCodec(cfg.DataEncryptionMethod, cfg.EncryptionKey)
	if err != nil {
		t.Fatalf("client codec init failed: %v", err)
	}
	client := New(cfg, nil, codec)
	if err := client.BuildConnectionMap(); err != nil {
		t.Fatalf("BuildConnectionMap failed: %v", err)
	}
	return client
}

// TAPTAP-FORK: moved verbatim from resolver_review_regression_test.go,
// which was not vendored (mock-server helpers); remaining tests use it.
// candidateSnapshotForTest obtains the current lease for synchronous fixture setup.
func candidateSnapshotForTest(p *ResolverPool, key string) Connection {
	conn, _ := p.GetConnectionByKey(key)
	return conn
}

// TAPTAP-FORK: moved verbatim from resolver_review_regression_test.go (not vendored).
func admitPoolTestBatch(p *ResolverPool, results []QualifiedResolver) {
	leasedResults := append([]QualifiedResolver(nil), results...)
	for i := range leasedResults {
		result := &leasedResults[i]
		original := result.Connection
		lease, ok := p.AcquireCandidateForChecking(original.Key)
		if !ok {
			lease, _ = p.GetConnectionByKey(original.Key)
		}
		if original.UploadMTUBytes > 0 || original.DownloadMTUBytes > 0 {
			p.SetCheckingMTU(lease, CandidateMTUParams{UploadBytes: original.UploadMTUBytes, UploadChars: original.UploadMTUChars, DownloadBytes: original.DownloadMTUBytes, ResolveTime: original.MTUResolveTime})
		}
		result.Connection = candidateSnapshotForTest(p, original.Key)
	}
	p.AdmitStartupBatch(leasedResults)
}
