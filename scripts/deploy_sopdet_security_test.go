package scripts

import (
	"os"
	"strings"
	"testing"
)

func TestDeploySopdetHardensInstallBeforeDownloadAndExecution(t *testing.T) {
	sourceBytes, err := os.ReadFile("Deploy-Sopdet.ps1")
	if err != nil {
		t.Fatal(err)
	}
	source := string(sourceBytes)

	ordered := []string{
		"$InstallDir = Assert-NoReparsePoint -Path $InstallDir",
		"Protect-InstallDirectory -Path $InstallDir",
		"Assert-TrustedInstallContent -Path $InstallDir",
		"[Guid]::NewGuid().ToString('N')",
		"Invoke-WebRequest -Uri $Url -OutFile $staged",
		"Get-Sha256Hex -Path $staged",
		"[System.IO.File]::Move($staged, $exe)",
		"Get-Sha256Hex -Path $exe",
		"$version = (& $exe -version",
	}

	previous := -1
	for _, marker := range ordered {
		position := strings.Index(source, marker)
		if position < 0 {
			t.Fatalf("installer is missing security step %q", marker)
		}
		if position <= previous {
			t.Fatalf("security step %q is out of order", marker)
		}
		previous = position
	}

	for _, marker := range []string{
		"FileAttributes]::ReparsePoint",
		"SetAccessRuleProtection($true, $false)",
		"S-1-5-18",
		"S-1-5-32-544",
		"AreAccessRulesProtected",
		"GetOwner([System.Security.Principal.SecurityIdentifier])",
		"$privilegedFullControlRules -ne 2",
		"finally {",
		"Remove-Item -LiteralPath $staged",
	} {
		if !strings.Contains(source, marker) {
			t.Errorf("installer is missing hardening marker %q", marker)
		}
	}

	if strings.Contains(source, "-OutFile $exe") {
		t.Error("installer must not download directly to the predictable executable path")
	}
}
