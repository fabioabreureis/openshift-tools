#!/bin/bash

printf "\n%-20s %-40s %-60s %-50s\n" \
"NAMESPACE" "POD" "IMAGE" "FINDINGS"

printf '%0.s-' {1..180}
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

    # Base Images
    if [[ "$lower_image" =~ centos:7|rhel7|ubi7 ]]; then
        findings+="CRITICAL: Unsupported RHEL/CentOS7 base; "
    fi

    if [[ "$lower_image" =~ centos:6|rhel6 ]]; then
        findings+="CRITICAL: Unsupported RHEL/CentOS6 base; "
    fi

    # Java Detection
    if [[ "$lower_image" =~ openjdk:8|java8|jdk8 ]]; then
        findings+="HIGH: Old Java version detected; "
    elif [[ "$lower_image" =~ java|jdk|openjdk ]]; then
        findings+="REVIEW: Java runtime detected; "
    fi

    # Node Detection
    if [[ "$lower_image" =~ node:1[0-6] ]]; then
        findings+="HIGH: Old NodeJS detected; "
    elif [[ "$lower_image" =~ node|npm|yarn ]]; then
        findings+="REVIEW: NodeJS runtime detected; "
    fi

    # Python Detection
    if [[ "$lower_image" =~ python|django|flask|gunicorn ]]; then
        findings+="REVIEW: Python runtime detected; "
    fi

    # Dotnet Detection
    if [[ "$lower_image" =~ dotnet ]]; then
        findings+="REVIEW: .NET runtime detected; "
    fi

    if [[ -n "$findings" ]]; then
        printf "%-20s %-40s %-60s %-50s\n" \
        "$ns" "$pod" "$image" "$findings"
    fi

done