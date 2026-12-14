package com.caplagroup.interconnect.tile

import android.service.quicksettings.TileService

/**
 * Phase 0 placeholder.
 *
 * Phase 3: onClick launches a transparent Activity that reads the clipboard
 * (Android 10+ only allows clipboard reads from a foreground component) and
 * streams it to the trusted PC over mTLS. Doing the read from a real Activity —
 * not from this service directly — is what makes it work on modern Android.
 */
class ClipboardTileService : TileService() {
    override fun onClick() {
        super.onClick()
        // Phase 3: startActivityAndCollapse(...) -> foreground clipboard read -> POST /api/v1/clipboard.
    }
}
