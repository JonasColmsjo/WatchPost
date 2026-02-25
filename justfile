default:
    @just --list

python := env("HOME") + "/micromamba-base/bin/python3"
mongod := env("HOME") + "/bin/mongod"
mongosh := env("HOME") + "/bin/mongosh"
mongodump := env("HOME") + "/bin/mongodump"
dbpath := justfile_directory() + "/mongo-data"
logpath := justfile_directory() + "/mongo-log/mongod.log"
exportdir := justfile_directory() + "/exports"
ollama_ssh := env("OLLAMA_SSH_HOST", "")

# Sync everything: misp, reports, actors, darkweb (starts DB if needed)
sync *args:
    #!/usr/bin/env bash
    set -euo pipefail
    args="{{args}}"

    # Start DB if not running
    if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
        echo "=== Starting MongoDB ==="
        mkdir -p "{{dbpath}}" "$(dirname "{{logpath}}")"
        {{mongod}} --dbpath "{{dbpath}}" --logpath "{{logpath}}" --bind_ip 127.0.0.1 --port 27017 --fork
        echo ""
    fi

    skip_reports=false
    if [[ "$args" == *"--skip-reports"* ]]; then
        skip_reports=true
    fi

    echo "=== Syncing MISP feeds ==="
    {{python}} sync_feeds.py
    echo ""

    if [ "$skip_reports" = false ]; then
        echo "=== Syncing threat reports ==="
        if [ -n "{{ollama_ssh}}" ]; then
            {{python}} fetch_threat_reports.py --ollama-via-ssh "{{ollama_ssh}}" || echo "Warning: report sync failed (is Ollama reachable?)"
        else
            {{python}} fetch_threat_reports.py || echo "Warning: report sync failed (is Ollama running?)"
        fi
        echo ""
    else
        echo "=== Skipping threat reports (--skip-reports) ==="
        echo ""
    fi

    echo "=== Syncing threat actors ==="
    {{python}} sync_actors.py
    echo ""

    echo "=== Syncing dark web intel ==="
    {{python}} sync_darkweb.py sync
    echo ""

    echo "=== Done ==="
    {{python}} status_dashboard.py

# Install all prerequisites (MongoDB, Python, tools)
setup *args:
    cd ansible && ansible-playbook -i inventory.ini setup.yml {{args}}

# Dashboard: running processes, sync progress, database stats
status:
    #!/usr/bin/env bash
    set -euo pipefail

    echo "=== Processes ==="
    echo ""

    # Check mongod
    if pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
        pid=$(pgrep -f "mongod.*{{dbpath}}")
        echo "  mongod           ✓ running (pid $pid)"
    else
        echo "  mongod           ✗ stopped"
        echo ""
        echo "Start MongoDB with: just db start"
        exit 0
    fi

    # Check sync processes
    found_sync=false
    for script in sync_feeds.py fetch_threat_reports.py sync_actors.py sync_darkweb.py; do
        pids=$(pgrep -f "python3.*$script" 2>/dev/null || true)
        for pid in $pids; do
            # Skip if /proc entry doesn't exist (race condition)
            [ -f "/proc/$pid/cmdline" ] || continue
            found_sync=true
            label=$(echo "$script" | sed 's/.py$//' | sed 's/_/ /g')
            elapsed=$(ps -o etime= -p "$pid" 2>/dev/null | xargs)
            # Extract args after the script name
            cmdline=$(tr '\0' ' ' < /proc/$pid/cmdline 2>/dev/null)
            args=$(echo "$cmdline" | sed "s|.*$script||")
            echo "  $label  ✓ running (pid $pid, elapsed $elapsed)"
            if [ -n "$(echo "$args" | xargs)" ]; then
                echo "    cmd: python3 $script$args"
            fi
            # Show progress from progress file if available
            if [ "$script" = "fetch_threat_reports.py" ] && [ -f ".reports_sync_progress.json" ]; then
                {{python}} -c 'import json;p=json.load(open(".reports_sync_progress.json"));fd=p["feeds_done"];ft=p["feeds_total"];pd=p["posts_done"];pt=p["posts_total"];cur=p.get("current_feed","?");print("    progress: %d/%d feeds done, %d/%d posts done"%(fd,ft,pd,pt));print("    current:  %s (%d feeds, %d posts remaining)"%(cur,ft-fd,pt-pd))' 2>/dev/null || true
            fi
        done
    done
    if [ "$found_sync" = false ]; then
        echo "  sync processes   (none running)"
    fi

    echo ""

    # Database stats via Python
    {{python}} status_dashboard.py

# MongoDB: start, stop, shell, export, restore, save-export s3://bucket [--rotate N]
db *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-}"
    args="${all_args[*]:1}"
    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }
    case "$action" in
        start)
            mkdir -p "{{dbpath}}" "$(dirname "{{logpath}}")"
            if pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
                echo "mongod already running"
            else
                {{mongod}} --dbpath "{{dbpath}}" --logpath "{{logpath}}" --bind_ip 127.0.0.1 --port 27017 --fork
            fi
            ;;
        stop)
            {{mongosh}} --quiet --eval 'db.adminCommand({shutdown: 1})' 2>/dev/null || echo "mongod not running"
            ;;
        status)
            require_mongo
            {{python}} db_status.py
            ;;
        shell)
            require_mongo
            if [ -z "$args" ]; then
                {{mongosh}} --quiet
            else
                {{mongosh}} --quiet "$args"
            fi
            ;;
        export)
            require_mongo
            timestamp=$(date +%Y%m%d-%H%M%S)
            outdir="{{exportdir}}/misp-${timestamp}"
            mkdir -p "$outdir"
            echo "Exporting misp database to ${outdir}..."
            {{mongodump}} --db misp --gzip --out "$outdir"
            size=$(du -sh "$outdir" | cut -f1)
            echo ""
            echo "Export complete: ${outdir} (${size})"
            echo "Restore with:   just db restore ${outdir}"
            ;;
        restore)
            if [ -z "$args" ]; then
                echo "Usage: just db restore <export-dir>"
                echo ""
                echo "Available exports:"
                ls -1d {{exportdir}}/misp-* 2>/dev/null | while read d; do
                    size=$(du -sh "$d" | cut -f1)
                    echo "  $d  ($size)"
                done
                exit 1
            fi
            require_mongo
            echo "Restoring misp database from ${args}..."
            "$(dirname "{{mongodump}}")/mongorestore" --gzip --drop "$args"
            echo "Restore complete."
            ;;
        save-export)
            # Parse: just db save-export s3://bucket [--rotate N]
            s3_uri=""
            rotate=20
            set -- $args
            while [ $# -gt 0 ]; do
                case "$1" in
                    s3://*) s3_uri="$1" ;;
                    --rotate) shift; rotate="${1:-20}" ;;
                esac
                shift
            done
            if [ -z "$s3_uri" ]; then
                echo "Usage: just db save-export s3://bucket [--rotate N]"
                exit 1
            fi
            s3_uri="${s3_uri%/}"
            if ! command -v aws &>/dev/null; then
                echo "Error: aws CLI not found. Install with: pip install awscli" >&2
                exit 1
            fi
            require_mongo
            # Export
            timestamp=$(date +%Y%m%d-%H%M%S)
            outdir="{{exportdir}}/misp-${timestamp}"
            mkdir -p "$outdir"
            echo "Exporting misp database to ${outdir}..."
            {{mongodump}} --db misp --gzip --out "$outdir"
            # Tar (no extra compression — BSON files already gzipped)
            tarfile="misp-${timestamp}.tar"
            echo ""
            echo "Creating ${tarfile}..."
            tar -cf "{{exportdir}}/${tarfile}" -C "{{exportdir}}" "misp-${timestamp}"
            size=$(du -sh "{{exportdir}}/${tarfile}" | cut -f1)
            echo "Uploading ${tarfile} (${size}) to ${s3_uri}/..."
            aws s3 cp "{{exportdir}}/${tarfile}" "${s3_uri}/${tarfile}"
            rm "{{exportdir}}/${tarfile}"
            echo ""
            # Rotate — keep only the newest $rotate backups
            backups=$(aws s3 ls "${s3_uri}/" | grep -oP 'misp-\d{8}-\d{6}\.tar' | sort)
            count=$(echo "$backups" | grep -c . || true)
            if [ "$count" -gt "$rotate" ]; then
                delete_count=$((count - rotate))
                echo "Rotating: deleting ${delete_count} old backup(s) (keeping ${rotate})..."
                echo "$backups" | head -n "$delete_count" | while read file; do
                    echo "  removing ${file}"
                    aws s3 rm "${s3_uri}/${file}"
                done
            fi
            echo "Done. Backup: ${s3_uri}/${tarfile} (${count} total, limit ${rotate})"
            ;;
        *)
            echo "Usage: just db <start|stop|status|shell|export|restore|save-export>"
            echo ""
            echo "  start                   - Start local MongoDB"
            echo "  stop                    - Stop MongoDB"
            echo "  status                  - Show all databases with sizes"
            echo "  shell                   - Open mongosh (default db)"
            echo "  shell misp              - Open mongosh on misp db"
            echo "  export                  - Full database dump (gzip compressed)"
            echo "  restore <dir>           - Restore from a previous export"
            echo "  save-export s3://bucket  - Export + upload to S3"
            echo "  save-export s3://bucket --rotate 10  - Keep only 10 backups"
            ;;
    esac

# MISP feeds: probe, sync, status, recent [7d|2w|1m|1y]
misp *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-}"
    args="${all_args[*]:1}"
    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }
    case "$action" in
        probe)
            {{python}} probe_feeds.py $args
            ;;
        sync)
            require_mongo
            {{python}} sync_feeds.py $args
            ;;
        status)
            require_mongo
            {{python}} misp_status.py
            ;;
        recent)
            require_mongo
            {{python}} misp_recent.py ${args:-7d}
            ;;
        query)
            require_mongo
            {{python}} misp_show.py $args
            ;;
        *)
            echo "Usage: just misp <probe|sync|status|recent|query>"
            echo ""
            echo "  probe              - Probe all 88 feeds, write report.md"
            echo "  probe --timeout 15 - Probe with custom timeout"
            echo "  sync               - Sync MISP events to MongoDB (default: since 2023-01-01)"
            echo "  sync --dry-run     - Show what would be downloaded"
            echo "  sync --since 2024-01-01  - Sync from specific date"
            echo "  status             - Show MISP database stats"
            echo "  recent 7d          - Events published in the last 7 days"
            echo "  recent 2w          - Events published in the last 2 weeks"
            echo "  recent 1m          - Events published in the last month"
            echo "  query 3            - Show event #3 from recent listing"
            echo "  query APT28        - Search events by keyword"
            echo "  query \"KRVTZ 2026-02-05\" - Search by keyword + date"
            ;;
    esac

# Threat reports: sync, status, search, list
reports *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-}"
    args="${all_args[*]:1}"
    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }
    case "$action" in
        sync)
            require_mongo
            if [ -n "{{ollama_ssh}}" ]; then
                {{python}} fetch_threat_reports.py --ollama-via-ssh "{{ollama_ssh}}" $args
            else
                {{python}} fetch_threat_reports.py $args
            fi
            ;;
        status)
            require_mongo
            {{python}} reports_cli.py status
            ;;
        search)
            require_mongo
            text_flag=""
            query=""
            for a in ${all_args[@]:1}; do
                if [ "$a" = "--text" ]; then
                    text_flag="--text"
                else
                    query="$query $a"
                fi
            done
            query="$(echo "$query" | xargs)"
            {{python}} reports_cli.py search "$query" $text_flag
            ;;
        list)
            require_mongo
            {{python}} reports_cli.py list
            ;;
        *)
            echo "Usage: just reports <sync|status|search|list>"
            echo ""
            echo "  sync               - Fetch new RSS posts and extract actor intel via LLM"
            echo "  sync --dry-run     - Show new posts without processing"
            echo "  sync --feeds unit42 kaspersky  - Sync specific feeds only"
            echo "  status             - Show report collection stats"
            echo "  search \"APT28\"     - Search by actor, TTP, malware, CVE, etc."
            echo "  search \"Stockholm\" --text  - Full-text search (includes article body)"
            echo "  list               - List 20 most recent reports"
            ;;
    esac

# Dark web intel: sync, status, search, gangs [--online], forums [--online]
darkweb *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-}"
    args="${all_args[*]:1}"
    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }
    case "$action" in
        sync)
            require_mongo
            {{python}} sync_darkweb.py sync $args
            ;;
        status)
            require_mongo
            {{python}} sync_darkweb.py status
            ;;
        search)
            require_mongo
            {{python}} sync_darkweb.py search "$args"
            ;;
        gangs)
            require_mongo
            {{python}} sync_darkweb.py gangs $args
            ;;
        forums)
            require_mongo
            {{python}} sync_darkweb.py forums $args
            ;;
        *)
            echo "Usage: just darkweb <sync|status|search|gangs|forums>"
            echo ""
            echo "  sync               - Clone/pull deepdarkCTI, parse all, update DB"
            echo "  sync --dry-run     - Parse and show stats without writing"
            echo "  status             - Show dark web entity stats"
            echo "  search \"LockBit\"   - Search by name, URL, attack type"
            echo "  gangs              - List ransomware gangs"
            echo "  gangs --online     - List online ransomware gangs only"
            echo "  forums             - List forums, markets, MaaS"
            echo "  forums --online    - List online forums/markets only"
            ;;
    esac

# Exploited CVEs: status, search <query>, show <CVE-ID>
cves *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-}"
    args="${all_args[*]:1}"
    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }
    case "$action" in
        status)
            require_mongo
            {{python}} cves_cli.py status
            ;;
        search)
            require_mongo
            {{python}} cves_cli.py search "$args"
            ;;
        show)
            require_mongo
            {{python}} cves_cli.py show "$args"
            ;;
        *)
            echo "Usage: just cves <status|search|show>"
            echo ""
            echo "  status              - CVE stats: total, top vendors, vuln types"
            echo "  search \"Fortinet\"   - Search by CVE ID, vendor, type"
            echo "  show CVE-2024-21762 - Full CVE detail with actor/report cross-refs"
            ;;
    esac

# Threat actors: sync, status, search, show, list, profile <CODE>
actors *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-}"
    args="${all_args[*]:1}"
    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }
    case "$action" in
        sync)
            require_mongo
            {{python}} sync_actors.py $args
            ;;
        status)
            require_mongo
            {{python}} actors_cli.py status
            ;;
        search)
            require_mongo
            {{python}} actors_cli.py search "$args"
            ;;
        show)
            require_mongo
            {{python}} actors_cli.py show "$args"
            ;;
        list)
            require_mongo
            {{python}} actors_cli.py list $args
            ;;
        profile)
            require_mongo
            {{python}} actors_cli.py profile $args
            ;;
        *)
            echo "Usage: just actors <sync|status|search|show|list|profile>"
            echo ""
            echo "  sync               - Download & merge actor catalogs from 5 sources"
            echo "  sync --dry-run     - Download and show stats without writing to DB"
            echo "  sync --sources misp-galaxy mitre-attack  - Sync specific sources"
            echo "  status             - Show actor catalog stats"
            echo "  search \"APT28\"     - Search by name, alias, country, MITRE ID, etc."
            echo "  show \"APT28\"       - Full detail view for one actor"
            echo "  list origin        - List actors grouped by origin country"
            echo "  list origin SE     - List actors originating from SE"
            echo "  list region        - List actors grouped by targeted region"
            echo "  list region DE     - List actors targeting DE (Germany)"
            echo "  list industry      - List actors grouped by targeted industry"
            echo "  profile SE         - Full threat profile for a region (origin, industries, TTPs)"
            ;;
    esac
