import { generateKeyPairSync } from "node:crypto";
import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

// Throwaway RSA key made per test run, so the Google service-account JWT path runs for real.
const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
const testServiceAccount = JSON.stringify({
  client_email: "relay-test@example.iam.gserviceaccount.com",
  private_key: privateKey.export({ type: "pkcs8", format: "pem" }).toString(),
});

// Throwaway license signing key, also per run.
const license = generateKeyPairSync("rsa", { modulusLength: 2048 });

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: "./wrangler.toml" },
      miniflare: {
        bindings: {
          RELAY_TOKEN_SECRET: "test-secret-test-secret-test-secret-0123",
          PASSWORD_PEPPER: "test-pepper-test-pepper-test-pepper-0123456789",
          AUTH_SCRYPT_LOG_N: "4",
          // A local .dev.vars may turn code echo on; tests opt in per request instead.
          AUTH_DEV_ECHO: "0",
          DODO_API_BASE: "https://dodo.test",
          DODO_REMOTE_PRODUCT_IDS: "pdt_remote_m,pdt_remote_y",
          DODO_YEARLY_PRODUCT_IDS: "pdt_remote_y,pdt_remote_pass",
          DODO_PASS_PRODUCT_IDS: "pdt_remote_pass",
          DODO_LIFETIME_PRODUCT_IDS: "pdt_lifetime",
          PLAY_PACKAGE_NAME: "app.flowlink.test",
          PLAY_PRODUCT_IDS: "flowlink_remote",
          PLAY_ALLOW_TEST_PURCHASES: "false",
          GOOGLE_SERVICE_ACCOUNT_JSON: testServiceAccount,
          LICENSE_SIGNING_KEY: license.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64"),
          TEST_LICENSE_PUBKEY: license.publicKey.export({ format: "jwk" }).n!,
        },
      },
    }),
  ],
});
