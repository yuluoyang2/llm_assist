#!/usr/bin/env bash
set -euo pipefail

usage() {
	cat <<'EOF'
Usage:
  ./llm_assist/run_batch.sh [OPTIONS] [target1 target2 ...]

Options:
  -v, --version VER       Kernel version (default: 6.6; e.g. 6.18-pre)
  -f, --file FILE         Target list file (default: llm_assist/batch_targets.txt)
  -t, --timeout SEC       Max OpenCode time per target in seconds (default: 300 = 5m)
  -i, --max-iters N       Max QEMU executions per target (default: 6)
  -m, --model MODEL       OpenCode model ID (default: opencode-go/deepseek-v4.1-flash-fast)
  --agent-bin PATH        OpenCode binary (default: /home/lab420/.opencode/bin/opencode or PATH)
  --force                 Re-run even if hit_poc.c already exists for the target
  --minimal-context       Disable pre-packed AST/data context & ./kquery (ablation mode)
  --fast-fuzz             Enable Stage-1+2 parameterized harness + in-VM fast mutator
  --fuzz-budget SEC       Fast-track mutation budget per smoke-passed iter (default: 30)
  --keep-workspace        Keep /tmp/llm_assist_ws/<...> after each target
  -h, --help              Show this help

Examples:
  ./llm_assist/run_batch.sh
  ./llm_assist/run_batch.sh -t 300 -i 5 stack_map_get_build_id_offset nf_reinject
  ./llm_assist/run_batch.sh -t 360 -m opencode-go/deepseek-v4-pro
EOF
}

script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
pro_dir=$(cd -- "$script_dir/.." && pwd)

version="6.6"
target_file="$script_dir/batch_targets.txt"
agent_timeout=300
max_iters=6
max_calls=10
model="opencode-go/deepseek-v4.1-flash-fast"
agent_bin=""
force=0
minimal_ctx=0
fast_fuzz=0
fuzz_budget=30
keep_ws=0
targets=()

while [[ $# -gt 0 ]]; do
	case "$1" in
	-h|--help)
		usage
		exit 0
		;;
	-v|--version)
		version="$2"
		shift 2
		;;
	-f|--file)
		target_file="$2"
		shift 2
		;;
	-t|--timeout)
		agent_timeout="$2"
		shift 2
		;;
	-i|--max-iters)
		max_iters="$2"
		max_calls=$(( max_iters + 4 ))
		shift 2
		;;
	-m|--model)
		model="$2"
		shift 2
		;;
	--agent-bin)
		agent_bin="$2"
		shift 2
		;;
	--force)
		force=1
		shift
		;;
	--minimal-context)
		minimal_ctx=1
		shift
		;;
	--fast-fuzz)
		fast_fuzz=1
		shift
		;;
	--fuzz-budget)
		fuzz_budget="$2"
		shift 2
		;;
	--keep-workspace)
		keep_ws=1
		shift
		;;
	-*)
		echo "error: unknown option $1" >&2
		usage >&2
		exit 2
		;;
	*)
		targets+=("$1")
		shift
		;;
	esac
done

if [[ -z "$agent_bin" ]]; then
	if [[ -x "/home/lab420/.opencode/bin/opencode" ]]; then
		agent_bin="/home/lab420/.opencode/bin/opencode"
	else
		agent_bin=$(command -v opencode || true)
	fi
fi
if [[ -z "$agent_bin" || ! -x "$agent_bin" ]]; then
	echo "error: opencode binary not found (pass --agent-bin)" >&2
	exit 1
fi

if [[ ${#targets[@]} -eq 0 ]]; then
	if [[ ! -f "$target_file" ]]; then
		echo "error: target list not found: $target_file" >&2
		exit 1
	fi
	while IFS= read -r line || [[ -n "$line" ]]; do
		line="${line%%#*}"
		line="$(echo "$line" | xargs)"
		[[ -n "$line" ]] && targets+=("$line")
	done < "$target_file"
fi

if [[ ${#targets[@]} -eq 0 ]]; then
	echo "error: no targets specified" >&2
	exit 1
fi

archive_base="$pro_dir/experiments/linux-${version}/runs/llm_assist"
mkdir -p "$archive_base"
summary_rows=("target	status	iters	best_pcs	elapsed_sec	session_dir")

echo "================================================================"
echo "LLM Assist No-Seed Batch Run (linux-${version})"
echo "  targets : ${#targets[@]}"
echo "  timeout : ${agent_timeout}s/target | max_iters=${max_iters}"
echo "  agent   : ${agent_bin} ${model:+(--model $model)}"
echo "================================================================"

hits=0
total=${#targets[@]}
idx=0

for t in "${targets[@]}"; do
	idx=$((idx + 1))
	existing_hit=$(find "$archive_base/$t" -maxdepth 2 -name "hit_poc.c" 2>/dev/null | head -n 1 || true)
	if [[ $force -eq 0 && -n "$existing_hit" ]]; then
		echo "[$idx/$total] SKIP $t (already hit: $existing_hit)"
		summary_rows+=("${t}	ALREADY_HIT	-	-	0	$(dirname "$existing_hit")")
		hits=$((hits + 1))
		continue
	fi

	echo ""
	echo "[$idx/$total] >>> START $t (timeout=${agent_timeout}s, max_iters=${max_iters}) @ $(date '+%H:%M:%S')"
	cmd=(
		python3 "$script_dir/orchestrator.py"
		--version "$version"
		--target "$t"
		--no-seed
		--agent-bin "$agent_bin"
		--agent-timeout "$agent_timeout"
		--max-iters "$max_iters"
		--max-calls "$max_calls"
	)
	[[ -n "$model" ]] && cmd+=(--model "$model")
	[[ $minimal_ctx -eq 1 ]] && cmd+=(--minimal-context)
	[[ $fast_fuzz -eq 1 ]] && cmd+=(--fast-fuzz --fuzz-budget "$fuzz_budget")
	[[ $keep_ws -eq 1 ]] && cmd+=(--keep-workspace)

	set +e
	"${cmd[@]}"
	rc=$?
	set -e

	latest_sum=$(ls -1t "$archive_base/$t"/session_*/session_summary.json 2>/dev/null | head -n 1 || true)
	if [[ -n "$latest_sum" ]]; then
		row=$(python3 -c '
import json, sys
d = json.load(open(sys.argv[1]))
ag = d.get("agent") or {}
if d.get("hit_crash"):
    st = "HIT"
elif d.get("rate_limited") or ag.get("rate_limited"):
    st = "RATE_LIMITED"
elif ag.get("timed_out"):
    st = "TIMEOUT"
else:
    st = "MISS"
print("%s\t%s\t%s\t%s\t%s" % (st, d.get("exec_iters", 0), d.get("best_target_pcs", 0), ag.get("elapsed_sec", 0), d.get("priv_dir", "")))
' "$latest_sum")
		summary_rows+=("${t}	${row}")
		if [[ "$row" == HIT* ]]; then
			hits=$((hits + 1))
		fi
		echo "[$idx/$total] <<< DONE  $t -> $(echo "$row" | tr '\t' ' ')"
		if [[ "$row" == RATE_LIMITED* || $rc -eq 75 ]]; then
			echo "[$idx/$total] !!! Provider rate/usage limit reached — stopping batch early to avoid wasted runs."
			break
		fi
	else
		summary_rows+=("${t}	ERROR(rc=${rc})	0	0	0	-")
		echo "[$idx/$total] <<< ERROR $t (rc=$rc)"
		if [[ $rc -eq 75 ]]; then
			echo "[$idx/$total] !!! Provider rate/usage limit reached — stopping batch early."
			break
		fi
	fi
done

echo ""
echo "================================================================"
echo "Batch Finished: ${hits}/${total} HIT"
echo "================================================================"
printf '%s\n' "${summary_rows[@]}" | (column -t -s $'\t' 2>/dev/null || cat)
