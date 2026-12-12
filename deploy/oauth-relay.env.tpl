# 1Password template for the OAuth relay lines of /opt/citrate-identity/.env.
# References only. Inject using the staged validation procedure in
# docs/OAUTH_RELAY.md. Keep resolved values off the operator filesystem.
# Field labels match the 1Password items as of 2026-11-28.

# GitHub connections OAuth App (not the CITRATE_AA_GITHUB_* login app).
GITHUB_CLIENT_ID={{ op://citrate-infra/identity.oauth-relay/GITHUB_CLIENT_ID }}
GITHUB_CLIENT_SECRET={{ op://citrate-infra/identity.oauth-relay/GITHUB_CLIENT_SECRET }}

# Core Slack MCP user app. SLACK_APP_ID in the same item is informational and not read.
SLACK_CLIENT_ID={{ op://citrate-infra/identity.oauth-relay/SLACK_CLIENT_ID }}
SLACK_CLIENT_SECRET={{ op://citrate-infra/identity.oauth-relay/SLACK_CLIENT_SECRET }}

# LinkedIn "Sign In with LinkedIn using OpenID Connect" app (docs/OAUTH_LINKEDIN.md).
LINKEDIN_CLIENT_ID={{ op://citrate-infra/identity.linkedin-relay/LINKEDIN_CLIENT_ID }}
LINKEDIN_CLIENT_SECRET={{ op://citrate-infra/identity.linkedin-relay/LINKEDIN_CLIENT_SECRET }}

# Notion public integration (live on the relay since 2026-11-28 06:55Z).
NOTION_CLIENT_ID={{ op://citrate-infra/identity.oauth-relay/NOTION_CLIENT_ID }}
NOTION_CLIENT_SECRET={{ op://citrate-infra/identity.oauth-relay/NOTION_CLIENT_SECRET }}

# Core MCP apps. HubSpot uses the current rotated vault value.
ASANA_CLIENT_ID={{ op://citrate-infra/identity.oauth-relay/ASANA_CLIENT_ID }}
ASANA_CLIENT_SECRET={{ op://citrate-infra/identity.oauth-relay/ASANA_CLIENT_SECRET }}
HUBSPOT_CLIENT_ID={{ op://citrate-infra/identity.oauth-relay/HUBSPOT_CLIENT_ID }}
HUBSPOT_CLIENT_SECRET={{ op://citrate-infra/identity.oauth-relay/HUBSPOT_CLIENT_SECRET }}

# Core Google Desktop client (Drive, Sheets, Calendar). Not the
# CITRATE_AA_GOOGLE_* sign-in client.
GOOGLE_CLIENT_ID={{ op://citrate-infra/identity.oauth-relay/GOOGLE_CLIENT_ID }}
GOOGLE_CLIENT_SECRET={{ op://citrate-infra/identity.oauth-relay/GOOGLE_CLIENT_SECRET }}
