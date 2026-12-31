# Roles Anywhere AWS config helper for ahara-nas units.
# Mirrors ahara-trust/lib/aws-identity.nix: two-hop assume (entry role ->
# ahara-machine-appliance-nas). Uses systemd LoadCredential when provided and
# optionally falls back to keyPath for long-lived units that start before first
# enrollment completes.
{
  pkgs,
  certificate,
  keyCredential ? "ahara-identity-key",
  keyPath ? null,
  trustAnchorArn,
  profileArn,
  entryRoleArn,
  roleArn,
  region ? "us-east-1",
  sessionName ? "ahara-nas",
}:
let
  credentialProcess = pkgs.writeShellScript "ahara-nas-aws-credentials-${sessionName}" ''
    key_file=""
    if [ -n "''${CREDENTIALS_DIRECTORY:-}" ] && [ -r "$CREDENTIALS_DIRECTORY/${keyCredential}" ]; then
      key_file="$CREDENTIALS_DIRECTORY/${keyCredential}"
    ${
      if keyPath != null then
        ''
          elif [ -r "${keyPath}" ]; then
            key_file="${keyPath}"
        ''
      else
        ""
    }
    fi
    if [ -z "$key_file" ]; then
      echo "ahara-nas-aws-credentials: private key unavailable" >&2
      exit 1
    fi
    exec ${pkgs.aws-signing-helper}/bin/aws_signing_helper credential-process \
      --certificate ${certificate} \
      --private-key "$key_file" \
      --trust-anchor-arn ${trustAnchorArn} \
      --profile-arn ${profileArn} \
      --role-arn ${entryRoleArn} \
      --region ${region}
  '';
in
{
  inherit credentialProcess;

  awsConfig = pkgs.writeText "ahara-nas-aws-config-${sessionName}" ''
    [profile entry]
    region = ${region}
    credential_process = ${credentialProcess}

    [default]
    region = ${region}
    source_profile = entry
    role_arn = ${roleArn}
    role_session_name = ${sessionName}
  '';
}
