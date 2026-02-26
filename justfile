set dotenv-load

default:
    @just --list

python := env_var_or_default("PYTHON_PATH", env("HOME") + "/micromamba-base/bin/python3")
mongod := env_var_or_default("MONGOD_PATH", env("HOME") + "/bin/mongod")
mongosh := env_var_or_default("MONGOSH_PATH", env("HOME") + "/bin/mongosh")
mongodump := env_var_or_default("MONGODUMP_PATH", env("HOME") + "/bin/mongodump")
mongo_port := env_var_or_default("MONGO_PORT", "27017")
mongo_db := env_var_or_default("MONGO_DB", "misp")
dbpath := justfile_directory() + "/mongo-data"
logpath := justfile_directory() + "/mongo-log/mongod.log"
exportdir := justfile_directory() + "/exports"

# Sync data sources: just sync <all|misp|reports|actors|darkweb> [--dry-run] [options]
sync *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    action="${all_args[0]:-all}"
    args="${all_args[*]:1}"

    # Start DB if not running
    if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
        echo "=== Starting MongoDB ==="
        mkdir -p "{{dbpath}}" "$(dirname "{{logpath}}")"
        {{mongod}} --dbpath "{{dbpath}}" --logpath "{{logpath}}" --bind_ip 127.0.0.1 --port {{mongo_port}} --fork
        echo ""
    fi

    case "$action" in
        all)
            echo "=== Syncing MISP feeds ==="
            {{python}} sync_feeds.py $args
            echo ""
            echo "=== Syncing threat reports ==="
            {{python}} fetch_threat_reports.py $args || echo "Warning: report sync failed"
            echo ""
            echo "=== Syncing threat actors ==="
            {{python}} sync_actors.py $args
            echo ""
            echo "=== Syncing dark web intel ==="
            {{python}} sync_darkweb.py sync $args
            echo ""
            echo "=== Done ==="
            {{python}} status_dashboard.py
            ;;
        misp)
            {{python}} sync_feeds.py $args
            ;;
        reports)
            {{python}} fetch_threat_reports.py $args
            ;;
        actors)
            {{python}} sync_actors.py $args
            ;;
        darkweb)
            {{python}} sync_darkweb.py sync $args
            ;;
        *)
            echo "Usage: just sync <all|misp|reports|actors|darkweb> [options]"
            echo ""
            echo "  all                          - Sync everything (default)"
            echo "  misp [--since DATE]          - Sync MISP feeds"
            echo "  reports [--feeds f1 f2 ...]  - Fetch vendor blog RSS, extract via LLM"
            echo "  actors [--sources s1 s2 ...] - Download & merge threat actor catalogs"
            echo "  darkweb                      - Clone deepdarkCTI, parse all"
            echo ""
            echo "Add --dry-run to any subcommand for a preview."
            ;;
    esac

# Install all prerequisites (MongoDB, Python, tools)
setup *args:
    cd ansible && ansible-playbook -i inventory.ini setup.yml {{args}}

# Status: just status [misp|reports|actors|darkweb|cves]
status *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    source="${all_args[0]:-}"

    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }

    case "$source" in
        "")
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
            ;;
        misp)
            require_mongo
            {{python}} misp_status.py
            ;;
        reports)
            require_mongo
            {{python}} reports_cli.py status
            ;;
        actors)
            require_mongo
            {{python}} actors_cli.py status
            ;;
        darkweb)
            require_mongo
            {{python}} sync_darkweb.py status
            ;;
        cves)
            require_mongo
            {{python}} cves_cli.py status
            ;;
        *)
            echo "Usage: just status [misp|reports|actors|darkweb|cves]"
            echo ""
            echo "  (no arg)  - Full dashboard: processes, DB stats, sync progress"
            echo "  misp      - Per-feed stats: events, date range, last sync"
            echo "  reports   - Report collection stats + top actors"
            echo "  actors    - Actor catalog stats"
            echo "  darkweb   - Dark web entity stats"
            echo "  cves      - CVE stats: total, top vendors, types"
            ;;
    esac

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
                {{mongod}} --dbpath "{{dbpath}}" --logpath "{{logpath}}" --bind_ip 127.0.0.1 --port {{mongo_port}} --fork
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
            outdir="{{exportdir}}/{{mongo_db}}-${timestamp}"
            mkdir -p "$outdir"
            echo "Exporting {{mongo_db}} database to ${outdir}..."
            {{mongodump}} --db {{mongo_db}} --gzip --out "$outdir"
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
                ls -1d {{exportdir}}/{{mongo_db}}-* 2>/dev/null | while read d; do
                    size=$(du -sh "$d" | cut -f1)
                    echo "  $d  ($size)"
                done
                exit 1
            fi
            require_mongo
            echo "Restoring {{mongo_db}} database from ${args}..."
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
            outdir="{{exportdir}}/{{mongo_db}}-${timestamp}"
            mkdir -p "$outdir"
            echo "Exporting {{mongo_db}} database to ${outdir}..."
            {{mongodump}} --db {{mongo_db}} --gzip --out "$outdir"
            # Tar (no extra compression — BSON files already gzipped)
            tarfile="{{mongo_db}}-${timestamp}.tar"
            echo ""
            echo "Creating ${tarfile}..."
            tar -cf "{{exportdir}}/${tarfile}" -C "{{exportdir}}" "{{mongo_db}}-${timestamp}"
            size=$(du -sh "{{exportdir}}/${tarfile}" | cut -f1)
            echo "Uploading ${tarfile} (${size}) to ${s3_uri}/..."
            aws s3 cp "{{exportdir}}/${tarfile}" "${s3_uri}/${tarfile}"
            rm "{{exportdir}}/${tarfile}"
            echo ""
            # Rotate — keep only the newest $rotate backups
            backups=$(aws s3 ls "${s3_uri}/" | grep -oP '{{mongo_db}}-\d{8}-\d{6}\.tar' | sort)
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

# Search: just search <misp|reports|actors|darkweb|cves> <query> [--text]
search *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    source="${all_args[0]:-}"
    rest="${all_args[*]:1}"

    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }

    case "$source" in
        misp)
            require_mongo
            {{python}} misp_show.py $rest
            ;;
        reports)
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
        actors)
            require_mongo
            {{python}} actors_cli.py search "$rest"
            ;;
        darkweb)
            require_mongo
            {{python}} sync_darkweb.py search "$rest"
            ;;
        cves)
            require_mongo
            {{python}} cves_cli.py search "$rest"
            ;;
        *)
            echo "Usage: just search <misp|reports|actors|darkweb|cves> <query> [options]"
            echo ""
            echo "  misp \"APT28\"                - Search MISP events by keyword"
            echo "  reports \"APT28\"              - Search reports by actor, TTP, malware, CVE"
            echo "  reports \"Stockholm\" --text   - Full-text search (includes article body)"
            echo "  actors \"APT28\"               - Search actors by name, alias, country, MITRE ID"
            echo "  darkweb \"LockBit\"            - Search dark web by name, URL, attack type"
            echo "  cves \"Fortinet\"              - Search CVEs by ID, vendor, type"
            ;;
    esac

# Show: just show <misp|reports|actors|darkweb|cves> <subcommand|item> [options]
show *args:
    #!/usr/bin/env bash
    set -euo pipefail
    all_args=({{args}})
    source="${all_args[0]:-}"
    subcmd="${all_args[1]:-}"
    rest="${all_args[*]:2}"

    require_mongo() {
        if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
            echo "Error: MongoDB is not running. Start it with: just db start" >&2
            exit 1
        fi
    }

    case "$source" in
        misp)
            case "$subcmd" in
                recent)
                    require_mongo
                    {{python}} misp_recent.py ${rest:-7d}
                    ;;
                probe)
                    {{python}} probe_feeds.py $rest
                    ;;
                "")
                    echo "Usage: just show misp <N|recent|probe>"
                    echo ""
                    echo "  3                  - Show event #3 from recent listing"
                    echo "  recent 7d          - Events published in the last 7 days"
                    echo "  recent 2w          - Events published in the last 2 weeks"
                    echo "  recent 1m          - Events published in the last month"
                    echo "  probe              - Probe all 88 feeds, write report.md"
                    echo "  probe --timeout 15 - Probe with custom timeout"
                    ;;
                *)
                    require_mongo
                    {{python}} misp_show.py "$subcmd" $rest
                    ;;
            esac
            ;;
        reports)
            require_mongo
            {{python}} reports_cli.py list
            ;;
        actors)
            case "$subcmd" in
                list)
                    require_mongo
                    {{python}} actors_cli.py list $rest
                    ;;
                profile)
                    require_mongo
                    {{python}} actors_cli.py profile $rest
                    ;;
                "")
                    echo "Usage: just show actors <name|list|profile>"
                    echo ""
                    echo "  \"APT28\"            - Full detail view for one actor"
                    echo "  list origin        - List actors grouped by origin country"
                    echo "  list origin SE     - List actors originating from SE"
                    echo "  list region DE     - List actors targeting DE (Germany)"
                    echo "  list industry      - List actors grouped by targeted industry"
                    echo "  profile SE         - Full threat profile for a region"
                    ;;
                *)
                    require_mongo
                    {{python}} actors_cli.py show "$subcmd"
                    ;;
            esac
            ;;
        darkweb)
            case "$subcmd" in
                gangs)
                    require_mongo
                    {{python}} sync_darkweb.py gangs $rest
                    ;;
                forums)
                    require_mongo
                    {{python}} sync_darkweb.py forums $rest
                    ;;
                "")
                    echo "Usage: just show darkweb <gangs|forums>"
                    echo ""
                    echo "  gangs              - List ransomware gangs"
                    echo "  gangs --online     - List online ransomware gangs only"
                    echo "  forums             - List forums, markets, MaaS"
                    echo "  forums --online    - List online forums/markets only"
                    ;;
                *)
                    echo "Unknown darkweb subcommand: $subcmd"
                    echo "Usage: just show darkweb <gangs|forums>"
                    ;;
            esac
            ;;
        cves)
            if [ -z "$subcmd" ]; then
                echo "Usage: just show cves <CVE-ID>"
                echo ""
                echo "  CVE-2024-21762     - Full CVE detail with actor/report cross-refs"
            else
                require_mongo
                {{python}} cves_cli.py show "$subcmd"
            fi
            ;;
        *)
            echo "Usage: just show <misp|reports|actors|darkweb|cves> <subcommand|item> [options]"
            echo ""
            echo "  misp 3                       - Show event #3 from recent listing"
            echo "  misp recent 7d               - Events published in the last 7 days"
            echo "  misp probe                   - Probe all 88 feeds, write report.md"
            echo "  reports list                 - List 20 most recent reports"
            echo "  actors \"APT28\"               - Full detail view for one actor"
            echo "  actors list origin SE        - List actors by origin country"
            echo "  actors profile SE            - Full threat profile for a region"
            echo "  darkweb gangs --online       - List online ransomware gangs"
            echo "  darkweb forums               - List forums, markets, MaaS"
            echo "  cves CVE-2024-21762          - Full CVE detail with cross-refs"
            ;;
    esac

# Generate threat report: just report <sector> <region> [--data-only]
report *args:
    #!/usr/bin/env bash
    set -euo pipefail
    args="{{args}}"

    # Parse arguments
    sector=""
    region=""
    data_only=false
    for a in $args; do
        case "$a" in
            --data-only) data_only=true ;;
            *)
                if [ -z "$sector" ]; then
                    sector="$a"
                elif [ -z "$region" ]; then
                    region="$a"
                fi
                ;;
        esac
    done

    if [ -z "$sector" ] || [ -z "$region" ]; then
        echo "Usage: just report <sector> <region> [--data-only]"
        echo ""
        echo "  just report banking europe             - Full report (extract + LLM)"
        echo "  just report banking europe --data-only - Extract data only (skip LLM)"
        echo ""
        echo "Sectors: banking, healthcare, energy, government, telecom, technology,"
        echo "         manufacturing, retail, education, transport"
        echo "Regions: europe, north-america, middle-east, east-asia, southeast-asia,"
        echo "         south-asia, africa, south-america, oceania"
        exit 1
    fi

    # Require MongoDB
    if ! pgrep -f "mongod.*{{dbpath}}" > /dev/null 2>&1; then
        echo "Error: MongoDB is not running. Start it with: just db start" >&2
        exit 1
    fi

    # Extract data
    datafile="/tmp/report-data-${sector}-${region}.txt"
    echo "Extracting data for ${sector} in ${region}..."
    {{python}} extract_report_data.py --sector "$sector" --region "$region" > "$datafile"

    lines=$(wc -l < "$datafile")
    echo "Extracted ${lines} lines of data to ${datafile}"

    if [ "$data_only" = true ]; then
        echo ""
        cat "$datafile"
        exit 0
    fi

    # Require claude CLI
    if ! command -v claude &>/dev/null; then
        echo "Error: claude CLI not found. Install from https://docs.anthropic.com/en/docs/claude-code" >&2
        echo "You can still use --data-only to extract data without the LLM step."
        exit 1
    fi

    # Render prompt (substitute placeholders)
    today=$(date +%Y-%m-%d)
    data=$(cat "$datafile")
    prompt=$(cat PROMPT-sector-report.md)
    prompt="${prompt//\{\{SECTOR\}\}/$sector}"
    prompt="${prompt//\{\{REGION\}\}/$region}"
    prompt="${prompt//\{\{DATE\}\}/$today}"
    prompt="${prompt//\{\{DATA\}\}/$data}"

    # Generate report
    mkdir -p reports
    outfile="reports/${sector}-${region}-${today}.md"
    echo "Generating report via claude..."
    echo "$prompt" | claude -p --dangerously-skip-permissions > "$outfile"

    # Validate output
    out_lines=$(wc -l < "$outfile")
    if [ "$out_lines" -lt 20 ]; then
        echo "Warning: output is only ${out_lines} lines — may be incomplete" >&2
        echo "Check: ${outfile}"
        exit 1
    fi

    echo "Report generated: ${outfile} (${out_lines} lines)"
