#!/bin/bash

set -euo pipefail

printf "\n%-20s %-40s %-60s %-60s\n" \
"NAMESPACE" "POD" "IMAGE" "FINDINGS"

printf '%0.s-' {1..190}
echo


oc get pods -A -o json | jq -r '
.items[]
| select(
    (.metadata.namespace | startswith("openshift-") | not)
    and
    (.metadata.namespace | startswith("kube-") | not)
)
| .metadata.namespace as $ns
| .metadata.name as $pod
| .spec.containers[]
| [$ns,$pod,.image]
| @tsv
' | while IFS=$'\t' read -r ns pod image; do

    findings=""
    lower_image=$(echo "$image" | tr '[:upper:]' '[:lower:]')

    # -----------------------------
    # Normalize image reference
    # -----------------------------
    normalized_image="$image"

    if [[ "$image" == *"@sha256:"* ]]; then
        before_digest="${image%@*}"
        digest="${image#*@}"

        if [[ "${before_digest##*/}" == *":"* ]]; then
            before_digest="${before_digest%:*}"
        fi

        normalized_image="${before_digest}@${digest}"
    fi


    # -----------------------------
    # Layer 1 - Image Heuristics
    # -----------------------------
    if [[ "$lower_image" =~ centos:7|rhel7|ubi7 ]]; then
        findings+="CRITICAL: Unsupported RHEL/CentOS7 base; "
    fi

    if [[ "$lower_image" =~ centos:6|rhel6 ]]; then
        findings+="CRITICAL: Unsupported RHEL/CentOS6 base; "
    fi

    if [[ "$lower_image" =~ openjdk:8|java8|jdk8 ]]; then
        findings+="HIGH: Old Java runtime detected; "

    elif [[ "$lower_image" =~ java|jdk|openjdk ]]; then
        findings+="REVIEW: Java runtime detected; "
    fi

    if [[ "$lower_image" =~ node:1[0-6] ]]; then
        findings+="HIGH: Old NodeJS detected; "

    elif [[ "$lower_image" =~ node|npm|yarn ]]; then
        findings+="REVIEW: NodeJS runtime detected; "
    fi

    if [[ "$lower_image" =~ python|django|flask|gunicorn ]]; then
        findings+="REVIEW: Python runtime detected; "
    fi


    # -----------------------------
    # Layer 2 - Metadata Inspection
    # -----------------------------
    inspect=$(skopeo inspect "docker://$normalized_image" 2>/dev/null || true)


    if [[ -n "$inspect" ]]; then

        # Runtime hints from metadata
        if echo "$inspect" | grep -qiE \
        "JAVA_HOME|openjdk|java"; then

            findings+="REVIEW: Java metadata detected; "
        fi

        if echo "$inspect" | grep -qiE \
        "NODE_VERSION|npm|node"; then

            findings+="REVIEW: Node metadata detected; "
        fi

        if echo "$inspect" | grep -qiE \
        "PYTHON_VERSION|python"; then

            findings+="REVIEW: Python metadata detected; "
        fi


        # Explicit cgroups v1 indicators
        if echo "$inspect" | grep -qiE \
        "memory.limit_in_bytes|cpu.cfs_quota_us|cpu.shares|/sys/fs/cgroup/memory"; then

            findings+="HIGH: Legacy cgroups v1 reference found; "
        fi


        # Entrypoint / custom launcher review
        if echo "$inspect" | grep -qiE \
        "entrypoint|cmd"; then

            findings+="REVIEW: Custom startup command detected; "
        fi

    else

        findings+="REVIEW: Unable to inspect metadata; "
    fi


    # -----------------------------
    # Output if findings exist
    # -----------------------------
    if [[ -n "$findings" ]]; then

        printf "%-20s %-40s %-60s %-60s\n" \
        "$ns" "$pod" "$image" "$findings"
    fi

done
