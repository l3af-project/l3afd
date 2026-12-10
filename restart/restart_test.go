// Copyright Contributors to the L3AF Project.
// SPDX-License-Identifier: Apache-2.0

package restart

import (
	"context"
	"testing"

	"github.com/l3af-project/l3afd/v2/config"
	"github.com/l3af-project/l3afd/v2/models"
)

// deserializeProgram must restore IfaceName, otherwise IsLoaded's
// interface-attachment check stays disabled after a graceful restart.
func TestDeserializeProgram_RestoresIfaceName(t *testing.T) {
	r := &models.L3AFMetaData{
		Program:        models.BPFProgram{Name: "ratelimiting", ProgType: models.XDPType},
		BpfMaps:        []string{},
		MetricsBpfMaps: map[string]models.MetaMetricsBPFMap{},
	}
	g, err := deserializeProgram(context.Background(), r, &config.Config{}, "eth0", models.XDPIngressType)
	if err != nil {
		t.Fatalf("deserializeProgram() unexpected error = %v", err)
	}
	if g.IfaceName != "eth0" {
		t.Errorf("deserializeProgram() IfaceName = %q, want %q", g.IfaceName, "eth0")
	}
}

func TestGetValueofLabel(t *testing.T) {
	b := []models.Label{
		{
			Name:  "iface",
			Value: "fakeif0",
		},
	}
	q := "iface"
	ans := "fakeif0"
	t.Run("goodtest", func(t *testing.T) {
		if ans != getValueofLabel(q, b) {
			t.Errorf("GetValueofLabel failed")
		}
	})
}
