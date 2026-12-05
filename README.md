# ![Feron ID](./meta/feron-id-banner.svg)

**A mobile credential wallet.**

Hold and present credentials tied to your DID, or verify credentials without a wallet identity.

## → Development

Feron ID uses [devenv](https://devenv.sh) for reproducible development environments.
Get that installed, and then:

```sh
devenv shell # Activate the development environment.
npm install # Install frontend dependencies.
adb reverse tcp:26657 tcp:26657 # Connect the phone to the local Anchor RPC.
adb reverse tcp:3000 tcp:3000 # Connect the phone to the local Charter claim server.
npm run android:dev # Build and launch the app on Android.
```

Start the local Anchor devnet first. The Android debug build uses its genesis
from the sibling Anchor checkout and reaches the same RPC port as Charter over
USB. Override the build settings with `FERON_ANCHOR_GENESIS` (a genesis file
path) and `FERON_ANCHOR_RPC_URL`. Android release builds require both settings
and an HTTPS RPC URL.

Claim links use HTTPS. Android debug builds also accept loopback HTTP links
from local Charter over USB.

## → Status

**Early-stage.**

⊹ [feron.id](https://feron.id) ◎ [Anchor](https://github.com/feron-id/anchor)
◎ [Charter](https://github.com/feron-id/charter)
