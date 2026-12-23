package main

import (
	"context"
	"os"
	"time"

	"github.com/kltngfw/ngfw/internal/connectivity"
	"github.com/kltngfw/ngfw/internal/dataplane"
	"github.com/kltngfw/ngfw/internal/domain"
)

// Empty opt-in preserves the existing engine path, including no extra native
// probing. An invalid explicit deployment fails startup instead of losing the
// security extension while claiming successful startup.
func registerAdmissionDeployment(ctx context.Context, nft *dataplane.NftRunner, path string) error {
	if path == "" {
		return nil
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r, err := dataplane.LoadAdmissionDeployment(ctx, path, executable, dataplane.ExecProtectionInventoryProbe{NftBinary: os.Getenv("NGFW_NFT_BINARY"), IPBinary: os.Getenv("NGFW_IP_BINARY")})
	if err != nil {
		return err
	}
	return nft.RegisterAdmission(ctx, r)
}

func compileStartupProgram(nft *dataplane.NftRunner, c domain.Config, generation uint64, caps connectivity.Capabilities) (connectivity.Program, error) {
	if _, ready := nft.AdmissionReservation(); ready {
		return nft.CompileRegisteredAdmissionProgram(c, generation, caps)
	}
	return connectivity.CompileForCapabilities(c, generation, caps)
}

func registerComposedAdmissionDeployment(ctx context.Context, nft *dataplane.NftRunner, path, statePath string) error {
	if path == "" {
		return nil
	}
	r, ready := nft.AdmissionReservation()
	if !ready {
		return domain.ErrProtectionUnsupported
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	reg, err := dataplane.LoadComposedAdmissionDeployment(ctx, path, executable, r, dataplane.ExecProtectionInventoryProbe{NftBinary: os.Getenv("NGFW_NFT_BINARY"), IPBinary: os.Getenv("NGFW_IP_BINARY")})
	if err != nil {
		return err
	}
	return nft.RegisterComposedAdmissionStartup(ctx, reg, statePath)
}
