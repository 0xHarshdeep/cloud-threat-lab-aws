# Network, DNS and VPC Flow troubleshooting notes

These are operational notes for the `modules/network` VPC and flow logs. The lab VPC
is intentionally idle (no NAT, no internet gateway, no EC2 by default), so flow logs
are expected to be sparse until something generates traffic.

## Flow logs are empty or sparse

- Delivery is batched (minutes, not seconds). Check `aws ec2 describe-flow-logs`
  shows `FlowLogStatus: ACTIVE`.
- The lab sends flow logs to CloudWatch Logs via the `lab-flow-logs` IAM role (see
  `modules/network/main.tf`). For an S3 destination the bucket policy would need
  `delivery.logs.amazonaws.com` with `s3:PutObject` and an `aws:SourceAccount` condition.
- No traffic on the ENI means no records. Private subnets with no instances/NAT produce
  nothing. Generate traffic deliberately (temporary free-tier-eligible instance or
  VPC Reachability Analyzer), or document the gap.

## Reading a flow log record

Field order: `version account-id interface-id srcaddr dstaddr srcport dstport protocol
packets bytes start end action log-status`. `action` is `ACCEPT` or `REJECT`.
`log-status` of `NODATA`/`SKIPDATA` means the log record skipped data, not a network
verdict. Protocol 6 = TCP, 17 = UDP, 1 = ICMP.

## DNS

- VPC DNS resolves through the Route 53 Resolver at `169.254.169.253`; verify
  `enableDnsSupport` and `enableDnsHostnames` on the VPC.
- Flow logs show UDP/53 packets to the resolver, not query names. For DNS names,
  enable Route 53 Resolver query logging (check pricing) or capture with `tcpdump`.
- GuardDuty DNS findings (e.g. `Trojan:EC2/DNSDataExfiltration`) are the cloud-native
  signal.

## NACL vs security group

- Security groups are stateful and allow-only. NACLs are stateless and need rules in
  both directions including ephemeral ports (1024-65535).
- Outbound succeeds but return traffic times out: classic missing ephemeral-port NACL
  rule.
- The lab security group (`lab-empty-sg`) has no ingress/egress rules on purpose.

## Instance metadata

- Traffic to `169.254.169.254` is link-local and can appear in flow logs.
- IMDSv2 (`http_tokens = "required"` in `aws_instance.metadata_options`) is the control.

## Quick checks

```bash
aws ec2 describe-flow-logs --filters Name=resource-id,Values=<vpc-id>
aws ec2 describe-security-groups --group-ids <sg>
aws ec2 describe-network-acls --filters Name=vpc-id,Values=<vpc-id>
aws ec2 describe-vpc-attribute --vpc-id <vpc> --attribute enableDnsSupport
aws logs describe-log-groups --log-group-name-prefix /aws/vpc-flow-logs/lab
```
