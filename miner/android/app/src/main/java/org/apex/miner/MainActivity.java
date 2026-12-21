package org.apex.miner;

import android.app.Activity;
import android.os.Bundle;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;
import java.io.IOException;

/** Shows the bundled web miner. Mining stops whenever the app leaves the screen. */
public class MainActivity extends Activity {
    private static final String HOST = "appassets.androidplatform.net";
    private WebView web;

    @Override
    protected void onCreate(Bundle saved) {
        super.onCreate(saved);
        web = new WebView(this);
        web.getSettings().setJavaScriptEnabled(true);
        web.getSettings().setDomStorageEnabled(true);
        web.setWebChromeClient(new WebChromeClient());
        web.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                return asset(r.getUrl().getHost(), r.getUrl().getPath());
            }
        });
        setContentView(web);
        web.loadUrl("https://" + HOST + "/index.html");
    }

    private WebResourceResponse asset(String host, String path) {
        if (HOST.equals(host) && path != null && path.length() > 1) {
            String name = path.substring(1);
            String type = name.endsWith(".js") ? "text/javascript"
                    : name.endsWith(".wasm") ? "application/wasm" : "text/html";
            try {
                return new WebResourceResponse(type, "utf-8", getAssets().open(name));
            } catch (IOException missing) {
                // fall through to the empty response
            }
        }
        return new WebResourceResponse("text/plain", "utf-8", new ByteArrayInputStream(new byte[0]));
    }

    @Override
    protected void onStop() {
        // Reloading kills the worker, so nothing keeps mining off screen.
        web.reload();
        super.onStop();
    }

    @Override
    protected void onDestroy() {
        web.destroy();
        super.onDestroy();
    }
}
