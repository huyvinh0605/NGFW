package main

import (
    "encoding/json"
    "fmt"
    "os"
    "github.com/kltngfw/ngfw/internal/config"
    "github.com/kltngfw/ngfw/internal/connectivity"
    "github.com/kltngfw/ngfw/internal/domain"
)

// Calls the same pure checks used by API validateCandidateConfigWithNetworkServices.
// No service, engine activation, network listener, VM or mutation is involved.
func main() {
    if len(os.Args) != 2 { panic("usage: validate_seed core.json") }
    f, err := os.Open(os.Args[1]); if err != nil { panic(err) }; defer f.Close()
    var candidate domain.Config
    decoder := json.NewDecoder(f); decoder.DisallowUnknownFields()
    if err := decoder.Decode(&candidate); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
    checks := map[string][]string{
        "config.Validator.Validate": (config.Validator{}).Validate(candidate),
        "config.ExactDuplicatePolicyErrorsForConfig": config.ExactDuplicatePolicyErrorsForConfig(candidate),
        "config.UnreachablePolicyErrorsForConfig": config.UnreachablePolicyErrorsForConfig(candidate),
    }
    if candidate.NetworkServices != nil { checks["network_services"] = []string{"M5 is out of scope"} }
    _, compileErr := connectivity.CompileForCapabilities(candidate, 1, connectivity.Capabilities{Inspection:true, RequestGate:true, NetworkServices:false})
    if compileErr != nil { checks["connectivity.CompileForCapabilities"] = []string{compileErr.Error()} } else { checks["connectivity.CompileForCapabilities"] = []string{} }
    passed := true
    for _, failures := range checks { if len(failures)>0 { passed=false } }
    json.NewEncoder(os.Stdout).Encode(map[string]any{"schema_decode":"DisallowUnknownFields", "known_schema_core_only":true, "network_services_enabled":false, "checks":checks, "passed":passed})
    if !passed { os.Exit(1) }
}
