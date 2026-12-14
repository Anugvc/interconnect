package com.caplagroup.interconnect.share

import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity

/**
 * Phase 0 placeholder.
 *
 * Phase 3: handles ACTION_SEND / ACTION_SEND_MULTIPLE, streams the shared
 * content:// file(s) to the trusted PC in chunks (constant memory), using a
 * transfer-scoped foreground service / expedited WorkManager so large uploads
 * survive the Activity going away. See docs/protocol.md (POST /api/v1/file).
 */
class ShareReceiverActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Phase 3: read intent EXTRA_STREAM / EXTRA_TEXT and upload, then finish.
        finish()
    }
}
