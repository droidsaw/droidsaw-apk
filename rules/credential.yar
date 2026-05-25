// Credential scanner rules for droidsaw-apk.
//
// Written from public vendor documentation. Each rule should match a
// well-documented secret format and come with context checks to reduce
// false positives.
//
// Author: droidsaw-apk
// Created: 2026-04-12

rule aws_access_key_id
{
    meta:
        category = "credential"
        vendor = "AWS"
        source = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html"
        description = "AWS IAM access key identifier, prefix AKIA followed by 16 uppercase alphanumeric chars"
        severity = "critical"

    strings:
        // AKIA: long-term IAM user access key. ASIA: short-term STS session
        // key. Both can authenticate API calls and are actionable findings.
        // AROA/AIPA are role/instance-profile *identifiers*, not credentials —
        // they cannot authenticate API requests and are excluded here.
        $akia = /AKIA[0-9A-Z]{16}/
        $asia = /ASIA[0-9A-Z]{16}/

    condition:
        any of them
}

rule google_api_key
{
    meta:
        category = "credential"
        vendor = "Google"
        source = "https://cloud.google.com/docs/authentication/api-keys"
        description = "Google API key (AIza prefix). Present in ~90% of Android apps; almost always package-restricted. Verify restrictions before treating as actionable."
        severity = "medium"

    strings:
        $key = /AIza[0-9A-Za-z_\-]{35}/

    condition:
        $key
}

rule firebase_realtime_db_url
{
    meta:
        category = "credential"
        vendor = "Google"
        source = "https://firebase.google.com/docs/database"
        description = "Firebase Realtime Database URL — presence does not imply exposure but is a worth-checking endpoint"
        severity = "info"

    strings:
        $rtdb_old = /https:\/\/[a-z0-9][a-z0-9-]+\.firebaseio\.com/
        $rtdb_new = /https:\/\/[a-z0-9][a-z0-9-]+\.(europe-west1|asia-southeast1|us-central1)\.firebasedatabase\.app/

    condition:
        any of them
}

rule stripe_live_secret_key
{
    meta:
        category = "credential"
        vendor = "Stripe"
        source = "https://stripe.com/docs/keys"
        description = "Stripe live-mode secret key. sk_live_ prefix means production API access."
        severity = "critical"

    strings:
        $sk_live = /sk_live_[A-Za-z0-9]{24,99}/

    condition:
        $sk_live
}

rule stripe_publishable_key
{
    meta:
        category = "credential"
        vendor = "Stripe"
        description = "Stripe publishable key — not sensitive by itself but reveals merchant identity"
        severity = "info"

    strings:
        $pk_live = /pk_live_[A-Za-z0-9]{24,99}/

    condition:
        $pk_live
}

rule slack_webhook_url
{
    meta:
        category = "credential"
        vendor = "Slack"
        source = "https://api.slack.com/messaging/webhooks"
        description = "Slack incoming webhook URL. Anyone with this URL can post to the channel."
        severity = "high"

    strings:
        $webhook = /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{8,}\/B[A-Z0-9]{8,}\/[A-Za-z0-9]{20,}/

    condition:
        $webhook
}

rule github_personal_access_token
{
    meta:
        category = "credential"
        vendor = "GitHub"
        source = "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens"
        description = "GitHub personal access token. ghp_ is classic, github_pat_ is fine-grained."
        severity = "critical"

    strings:
        $classic = /ghp_[A-Za-z0-9]{36}/
        $fine_grained = /github_pat_[A-Za-z0-9_]{82}/

    condition:
        any of them
}

rule sendgrid_api_key
{
    meta:
        category = "credential"
        vendor = "SendGrid"
        description = "SendGrid API key, prefix SG. followed by 22 chars, dot, 43 chars"
        severity = "high"

    strings:
        $key = /SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}/

    condition:
        $key
}

rule twilio_account_sid
{
    meta:
        category = "credential"
        vendor = "Twilio"
        description = "Twilio account SID, AC prefix + 32 hex chars"
        severity = "info"

    strings:
        $sid = /AC[0-9a-f]{32}/

    condition:
        $sid
}

rule mailgun_api_key
{
    meta:
        category = "credential"
        vendor = "Mailgun"
        description = "Mailgun API key, key- prefix + 32 hex chars"
        severity = "high"

    strings:
        $key = /key-[0-9a-f]{32}/

    condition:
        $key
}

rule jwt_token
{
    meta:
        category = "credential"
        description = "JWT token with three base64url segments. High FP rate without context; reported as Info."
        severity = "info"

    strings:
        // JWT header usually starts with eyJ (base64url of '{"'). Require three segments.
        $jwt = /eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}/

    condition:
        $jwt
}

rule openai_api_key
{
    meta:
        category = "credential"
        vendor = "OpenAI"
        source = "https://platform.openai.com/docs/api-reference/authentication"
        description = "OpenAI API key. sk- prefix; legacy keys are 51 chars total, project keys use sk-proj-."
        severity = "critical"

    strings:
        // Legacy user key: sk- + 48 alphanumeric chars (exact length)
        $legacy  = /sk-[A-Za-z0-9]{48}/
        // Project-scoped key: sk-proj- + base64url payload (100+ chars)
        $project = /sk-proj-[A-Za-z0-9_\-]{80,}/
        // Service account key: sk-svcacct-
        $svc     = /sk-svcacct-[A-Za-z0-9_\-]{80,}/

    condition:
        any of them
}

rule anthropic_api_key
{
    meta:
        category = "credential"
        vendor = "Anthropic"
        source = "https://docs.anthropic.com/en/api/getting-started"
        description = "Anthropic Claude API key. sk-ant-api prefix followed by version and base64url payload."
        severity = "critical"

    strings:
        $key = /sk-ant-api\d{2}-[A-Za-z0-9_\-]{90,}/

    condition:
        $key
}

rule huggingface_token
{
    meta:
        category = "credential"
        vendor = "Hugging Face"
        source = "https://huggingface.co/docs/hub/security-tokens"
        description = "Hugging Face user access token or fine-grained token."
        severity = "high"

    strings:
        // Legacy user access token: hf_ + 34 chars
        $user = /hf_[A-Za-z0-9]{34}/
        // Fine-grained token: hf_... longer
        $fine = /hf_[A-Za-z0-9]{50,}/

    condition:
        any of them
}

rule mapbox_secret_token
{
    meta:
        category = "credential"
        vendor = "Mapbox"
        source = "https://docs.mapbox.com/accounts/guides/tokens/"
        description = "Mapbox secret token (sk.) — grants full API access including private resources."
        severity = "critical"

    strings:
        $secret = /sk\.eyJ1IjoiM?[A-Za-z0-9\._\-]{50,}/

    condition:
        $secret
}

rule mapbox_public_token
{
    meta:
        category = "credential"
        vendor = "Mapbox"
        description = "Mapbox public token (pk.) — expected in client apps but reveals account identity."
        severity = "info"

    strings:
        $public = /pk\.eyJ1IjoiM?[A-Za-z0-9\._\-]{50,}/

    condition:
        $public
}

rule npm_token
{
    meta:
        category = "credential"
        vendor = "npm"
        source = "https://docs.npmjs.com/about-access-tokens"
        description = "npm access token — grants publish or read access to npm packages."
        severity = "high"

    strings:
        $tok = /npm_[A-Za-z0-9]{36}/

    condition:
        $tok
}

rule shopify_access_token
{
    meta:
        category = "credential"
        vendor = "Shopify"
        source = "https://shopify.dev/docs/api/usage/authentication"
        description = "Shopify private app or custom app access token."
        severity = "critical"

    strings:
        // Private app password (legacy)
        $priv = /shppa_[A-Za-z0-9]{32}/
        // Admin API access token (custom apps)
        $admin = /shpat_[A-Za-z0-9]{32}/
        // Storefront access token
        $store = /shpss_[A-Za-z0-9]{32}/

    condition:
        any of them
}

rule aws_secret_access_key
{
    meta:
        category = "credential"
        vendor = "AWS"
        source = "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html"
        description = "AWS secret access key — the secret half of an IAM credential pair. Anchored to a co-located AKIA/ASIA access-key-ID candidate AND a context keyword to reduce FP rate."
        severity = "critical"

    strings:
        // Context keywords that appear in config files and Java getters/setters
        // alongside the secret value. Required but not sufficient on their
        // own — AWS SDK class literals contain these keywords as parameter
        // names without any actual credential, producing FPs across Amazon
        // Alexa / AtoZ / Flex per `findings-batch-2026-05-04.md`
        // §"Per-tool complaints" #2.
        $ctx1 = "aws_secret_access_key" nocase
        $ctx2 = "AWS_SECRET_ACCESS_KEY" nocase
        $ctx3 = "secretAccessKey"
        $ctx4 = "SecretAccessKey"

        // Co-anchor: a real AWS credential pair always has the access key ID
        // (AKIA = long-term IAM, ASIA = short-term STS) within a few-hundred
        // bytes of the 40-char secret in config-style records. Require the
        // pair to co-occur within a 256-byte window in either order.
        // The window covers:
        //   JSON  `{"AccessKeyId":"AKIA...","SecretAccessKey":"<40>"}`
        //   INI   `aws_access_key_id=AKIA...\naws_secret_access_key=<40>`
        //   Java  field initializers in the same enclosing record
        // while excluding DEX-wide string-table collisions where the AWS SDK
        // keyword and a random 40-char base64-shaped string land in unrelated
        // parts of the same buffer.
        $paired_id_first  = /(AKIA|ASIA)[0-9A-Z]{16}[\x00-\xFF]{0,256}[A-Za-z0-9+\/]{40}/
        $paired_sec_first = /[A-Za-z0-9+\/]{40}[\x00-\xFF]{0,256}(AKIA|ASIA)[0-9A-Z]{16}/

    condition:
        any of ($ctx1, $ctx2, $ctx3, $ctx4) and
        any of ($paired_id_first, $paired_sec_first)
}

rule discord_bot_token
{
    meta:
        category = "credential"
        vendor = "Discord"
        source = "https://discord.com/developers/docs/reference#authentication"
        description = "Discord bot token — three base64url segments; grants full bot API access"
        severity = "critical"

    strings:
        // Format: base64(user_id) . base64(timestamp) . HMAC
        // First segment encodes the bot's snowflake ID (starts with M, N, or O for current ID ranges)
        $tok = /[MNO][A-Za-z0-9]{23}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27}/

    condition:
        $tok
}

rule telegram_bot_token
{
    meta:
        category = "credential"
        vendor = "Telegram"
        source = "https://core.telegram.org/bots/api#authorizing-your-bot"
        description = "Telegram bot API token — numeric bot ID followed by a colon and 35-char secret"
        severity = "critical"

    strings:
        $tok = /[0-9]{8,10}:[A-Za-z0-9_\-]{35}/

    condition:
        $tok
}

rule square_api_credential
{
    meta:
        category = "credential"
        vendor = "Square"
        source = "https://developer.squareup.com/docs/build-basics/access-tokens"
        description = "Square API key or OAuth access token"
        severity = "critical"

    strings:
        // Legacy API key: sq0 + type prefix (atp/csp/idp) + payload
        $legacy = /sq0[a-z]{3}-[0-9A-Za-z\-_]{22,43}/
        // Production OAuth token (EAAAl prefix, 60+ chars)
        $oauth  = /EAAAl[A-Za-z0-9_\-]{60,}/
        // Sandbox access token
        $sand   = /EAAAEOuv[A-Za-z0-9_\-]{40,}/

    condition:
        any of them
}

rule braintree_access_token
{
    meta:
        category = "credential"
        vendor = "Braintree (PayPal)"
        source = "https://developer.paypal.com/braintree/docs/start/overview"
        description = "Braintree OAuth access token — grants access to merchant payment processing"
        severity = "critical"

    strings:
        $tok = /access_token\$[a-z]{10}\$[a-z0-9]{32}/

    condition:
        $tok
}

rule plaid_access_token
{
    meta:
        category = "credential"
        vendor = "Plaid"
        source = "https://plaid.com/docs/api/tokens/"
        description = "Plaid access token or link token — grants access to user bank accounts"
        severity = "critical"

    strings:
        $access = /access-(production|sandbox|development)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/
        $link   = /link-(production|sandbox|development)-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/

    condition:
        any of them
}

rule cloudflare_api_token
{
    meta:
        category = "credential"
        vendor = "Cloudflare"
        source = "https://developers.cloudflare.com/fundamentals/api/get-started/create-token/"
        description = "Cloudflare API token — 40-char base64url string with recognisable entropy pattern."
        severity = "high"

    strings:
        // Cloudflare tokens are 40 chars of base64url. No reliable prefix,
        // but they commonly appear next to the string "cloudflare" or "CF_API".
        // Match conservatively: require a neighbouring context keyword.
        $cf1 = /[Cc]loudflare[^A-Za-z0-9]{0,32}[A-Za-z0-9_\-]{40}/
        $cf2 = /CF_API_TOKEN[^A-Za-z0-9]{0,16}[A-Za-z0-9_\-]{40}/

    condition:
        any of them
}
