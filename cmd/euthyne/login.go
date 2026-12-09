package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os/exec"
	"runtime"
	"time"

	"github.com/euthyne-labs/euthyne/internal/apiclient"
	"github.com/euthyne-labs/euthyne/internal/config"
	"github.com/euthyne-labs/euthyne/internal/devicelogin"
	"github.com/euthyne-labs/euthyne/internal/keys"
	"github.com/spf13/cobra"
)

var openBrowser = func(url string) error {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	return cmd.Process.Release()
}

var loginSleep = devicelogin.Sleep

func newLoginCmd(g *globals) *cobra.Command {
	var server string
	var noBrowser bool
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Sign this device in through your browser",
		Long:  "Starts a device sign-in: opens app.euthyne.com in your browser, where you confirm the code shown here and pick the organization. Then enrols this device's key with that organization. Nothing is recorded until you accept the recording terms with euthyne init.",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := g.stateDir()
			if err != nil {
				return err
			}
			cfg, err := config.Load(home)
			if err != nil && !errors.Is(err, config.ErrNotInitialized) {
				return err
			}
			u := newUI(cmd.OutOrStdout())
			cfg, err = g.deviceLogin(cmd.Context(), u, home, cfg, resolveServer(server, cfg), nil, !noBrowser)
			if err != nil {
				return err
			}
			return config.Save(home, cfg)
		},
	}
	cmd.Flags().StringVar(&server, "server", "", "Euthyne API base URL (env EUTHYNE_SERVER, default the enrolled server, else "+defaultServer+")")
	cmd.Flags().BoolVar(&noBrowser, "no-browser", false, "print the sign-in link instead of opening a browser")
	return cmd
}

func (g *globals) deviceLogin(ctx context.Context, u ui, home string, cfg config.Config, server string, consent *apiclient.Consent, browser bool) (config.Config, error) {
	if err := config.CheckServer(server); err != nil {
		return cfg, err
	}
	store, err := g.keyStore()
	if err != nil {
		return cfg, err
	}
	device, err := keys.LoadOrCreateDevice(store, rand.Reader)
	if err != nil {
		return cfg, fmt.Errorf("device key: %w", err)
	}
	pub := device.Key.Public().(ed25519.PublicKey)
	client := devicelogin.Client{BaseURL: server, HTTP: httpClient()}
	code, err := client.Start(ctx, devicelogin.CodeRequest{
		ClientName:    "euthyne-cli",
		OS:            runtime.GOOS + "/" + runtime.GOARCH,
		ClientVersion: version,
		PublicKey:     base64.StdEncoding.EncodeToString(pub),
	})
	if err != nil {
		return cfg, err
	}
	u.println(fmt.Sprintf("Type this code in your browser: %s", u.proof(code.UserCode)))
	opened := false
	if browser {
		opened = openBrowser(code.VerificationURI) == nil
	}
	if opened {
		u.println(u.muted("Opened " + code.VerificationURI + ". Waiting for your approval…"))
	} else {
		u.println("Open " + code.VerificationURI + u.muted(", type the code and approve. Waiting…"))
	}
	grant, err := client.Wait(ctx, code, time.Now, loginSleep)
	if err != nil {
		return cfg, err
	}
	if grant.Device != "" && grant.Device != device.Fingerprint() {
		return cfg, fmt.Errorf("the server approved device %s, this machine holds %s", grant.Device, device.Fingerprint())
	}
	enrolled, err := apiclient.Client{BaseURL: server, HTTP: httpClient()}.EnrolWithConsent(ctx, grant.EnrolmentToken, device.Key, consent)
	if err != nil {
		return cfg, err
	}
	if enrolled.Device != device.Fingerprint() {
		return cfg, fmt.Errorf("server enrolled device %s, this machine holds %s", enrolled.Device, device.Fingerprint())
	}
	if err := store.Put(deviceTokenName, []byte(enrolled.DeviceToken)); err != nil {
		return cfg, fmt.Errorf("store device token: %w", err)
	}
	cfg.Org, cfg.Human, cfg.Device, cfg.Server = enrolled.Org, enrolled.Human, enrolled.Device, server
	u.ok("Device %s signed in to org %s as %s", u.proof(device.Fingerprint()), cfg.Org, orDash(cfg.Human))
	return cfg, nil
}
