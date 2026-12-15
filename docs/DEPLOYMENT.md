# Deploying OneBigHead

CI publishes image candidates to GHCR. Copy the digest from the successful
workflow summary into `onebighead.app` in [shared/images.json](https://github.com/brporter/shared/blob/main/images.json).
Merge a separate PR there to deploy. Publishing a tag leaves production unchanged.
[Shared](https://github.com/brporter/shared) owns production Compose files, routes and rollback.

When a release includes schema changes, run the migration bundle before (or
right after) the image lands — the app tolerates a brief window where code is
ahead of schema only if the migration is additive, so prefer running it first.

## One-time setup

For a Linux x64 VM build, run `deployment/build/build.sh --clean --runtime linux-x64`.
Omit `--runtime` for a portable local build. Use
`-p:OneBigHeadWorkstationGC=true` with a Release publish to build the
workstation GC comparison candidate.

### 1. VM app stack

```bash
# On the VM
sudo mkdir -p /opt/onebighead
# Render the onebighead stack using shared/operations/release.py
# Copy deploy/vm/.env.example to /opt/onebighead/.env and fill in values
cd /opt/onebighead
sudo docker compose up -d
```

Start the shared platform and web network first.

### 2. Database access for the app

The `postgres` service initializes itself on first start from the `.env`
values: `POSTGRES_PASSWORD` sets the password for the `onebighead` role, and
the `onebighead` database is created automatically. The app connects over the
compose-internal network using `ConnectionStrings__DefaultConnection`
(`Host=postgres;...` — see `.env.example`); the database is not exposed
outside the VM.

Data lives in the `pgdata` named volume, so it survives container recreation
and image updates. Back it up with `pg_dump`:

```bash
cd /opt/onebighead
sudo docker compose exec postgres pg_dump -U onebighead onebighead > backup.sql
```

### 3. GitHub secrets

None. The pipeline pushes to ghcr.io with the automatic `GITHUB_TOKEN`.

The legacy secrets (`AZURE_*`, `JWT_SIGNING_KEY`, OAuth client IDs/secrets,
email settings) are no longer consumed — runtime values live in
`/opt/onebighead/.env` on the VM, and database operations are manual.

### 4. ghcr.io package visibility

The VM pulls anonymously, so the `onebighead` package must be **public**:
GitHub → your profile → Packages → `onebighead` → Package settings → Change
visibility. (Alternatively, `docker login ghcr.io` on the VM with a read-only
PAT and keep it private.)

### 5. DNS

Point `onebighead.com` (and `www`) at the VM's public IP. Caddy will obtain
certificates automatically once DNS resolves to the machine; until then it
retries issuance in the background without affecting other sites.

## Operations

```bash
sudo journalctl -u shell-release.service
cd /opt/onebighead
sudo docker compose logs -f app
```

### Applying migrations

The published image includes a self-contained EF bundle at `/app/efbundle`.
Run it from the VM against the postgres container using the app container's
own connection string:

```bash
cd /opt/onebighead
sudo docker compose exec app sh -c '/app/efbundle --connection "$ConnectionStrings__DefaultConnection"'
```

### Seeding a brand-new database

Seeding is a development feature: a Debug build of the backend accepts a
`--seed` flag that converges the database to the JSON files in
`backend/seeds`, then exits. Release builds (including the production image)
do not contain the flag. For the rare bootstrap of a brand-new production
database, run a Debug build from a workstation with the production connection
string:

```bash
cd backend/src/backend
ConnectionStrings__DefaultConnection="<production-connection-string>" \
  dotnet run -- --seed
```

The seed files ship in the image at `/app/seeds` for reference, and the
operation is idempotent: rows are matched by their check columns, inserted
when missing, and updated to match the files when present.

## History

The app previously deployed to Azure Container Apps with an Azure SQL
database. That pipeline, its Bicep provisioning, and the related scripts have
been removed — see git history if you need them.
