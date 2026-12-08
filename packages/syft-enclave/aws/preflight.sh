#!/usr/bin/env bash
# Check the account before creating trial resources that incur hourly charges.
set -euo pipefail
region=us-east-1
# Older accounts can have no Free Tier plan record. A deployment role may
# also have EC2 permissions without billing access; keep those accounts usable.
if plan=$(aws freetier get-account-plan-state --region "$region" --query accountPlanType --output text); then
    echo "AWS account plan: $plan"
else
    echo 'Account plan unavailable. Confirm eligibility in the AWS billing console.' >&2
fi
if [[ "$plan" == "FREE" ]]; then
    echo 'This AWS Free account plan cannot launch the m7i.2xlarge Nitro Sandbox parent.' >&2
    exit 1
fi
quota=$(aws service-quotas get-service-quota --region "$region" --service-code ec2 \
    --quota-code L-1216C47A --query Quota.Value --output text)
if (( ${quota%.*} < 8 )); then
    echo 'The m7i.2xlarge parent requires eight available Standard On-Demand vCPUs.' >&2
    exit 1
fi
zones=$(aws ec2 describe-instance-type-offerings --region "$region" --location-type availability-zone \
    --filters Name=instance-type,Values=m7i.2xlarge --query 'InstanceTypeOfferings[].Location' --output text)
if [[ -z "$zones" || "$zones" == "None" ]]; then
    echo 'No Availability Zone in us-east-1 offers the reference m7i.2xlarge.' >&2
    exit 1
fi
echo "Availability Zones offering m7i.2xlarge: $zones"
