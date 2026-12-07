---
title: List AWS IP ranges for your region
description: Get the public IP ranges AWS services use in your region, or only those your own AWS account uses, as an ingress and egress allowlist.
---

:::info At a glance
- **What it's for:** Get the public IP ranges (ingress and egress) used by all AWS services in your region, or only by your own account's resources and services, for firewall rules, proxy allowlists, and egress reviews.
- **Who it's for:** Teams that allowlist AWS traffic or review what an application may reach.
- **Before you start:** Threatlint installed. The full list needs no AWS sign-in. `--mine` needs AWS CLI v2 and a signed-in profile with read-only access to the account.
:::

`threatlint aws ip-ranges` reads the IP ranges AWS publishes for all its services at `https://ip-ranges.amazonaws.com/ip-ranges.json` and lists the ones for your region.

Each range is both where an AWS service answers (traffic leaving your network for AWS) and where AWS-originated traffic comes from (traffic arriving from AWS, such as Route 53 health checks or EC2 Instance Connect). AWS does not publish separate ingress and egress lists, so one list covers both directions.

## Which region

With no `--region`, the command uses your organization's AWS region: `THREATLINT_AWS_REGION`, then `awsRegion` in `~/.threatlint/org.json` (set by `threatlint setup`), then `us-west-2`. Pass `--region` once or more to choose others.

The region's Local Zones and Wavelength Zones are included. Their network border group (for example `us-west-2-lax-1`) is shown in JSON and CSV output.

## Get the list

One CIDR per line, IPv4 then IPv6, for every service in your region:

```bash
threatlint aws ip-ranges
```

The fewest CIDRs that cover the same addresses, for firewall rules. Adjacent and nested prefixes are merged:

```bash
threatlint aws ip-ranges --collapse -o aws-us-west-2.txt
```

With each prefix's region, network border group, and services, as JSON or CSV:

```bash
threatlint aws ip-ranges --format json -o aws-ip-ranges.json
```

```bash
threatlint aws ip-ranges --format csv -o aws-ip-ranges.csv
```

A count and the AWS publication date (`createDate`) go to standard error, so standard output stays clean for pipes.

## Only what your account uses (`--mine`)

`--mine` narrows the list to one AWS account. It reads the account, read-only, and lists two things, each labeled:

- **Your resources' own public IPs.** The public IPv4 and IPv6 addresses on the account's network interfaces, and its Elastic IPs, in each selected region. Each is labeled with the resource and its direction:

  | Resource | Direction |
  | --- | --- |
  | NAT gateway | egress: the source address of your private subnets' outbound traffic |
  | Application, Network, or Classic Load Balancer | ingress |
  | EC2 instance, ECS task, or public RDS instance with a public IP | ingress and egress |
  | Elastic IP not associated with anything | not in use (reserved, so you may still want it allowed) |

- **The published ranges of the AWS services the account uses.** Threatlint checks each service that has its own ranges in AWS's list with one read-only list call, such as `dynamodb list-tables` or `cloudfront list-distributions`, and keeps the services that return something. EC2 counts as in use when the account has network interfaces in the region.

```bash
threatlint aws login --profile appsec
```

```bash
threatlint aws ip-ranges --mine --aws-profile appsec --format json -o my-aws-ips.json
```

`--mine resources` lists only your resources' addresses, and `--mine services` lists only the service ranges. `--service` adds a service the lookup cannot detect, for example `--mine --service EC2_INSTANCE_CONNECT`.

The summary on standard error names the account, the services found in use, and any service it could not check.

### Which account

The profile comes from `--aws-profile`, then `THREATLINT_AWS_PROFILE` or `awsProfile` in `~/.threatlint/org.json`, then the AWS CLI's default credentials. The organization profile is often the account that holds Threatlint's shared parameters, not the one your workloads run in, so check the account number in the summary. For several accounts, run the command once per profile.

### What it reads, and the permissions it needs

Every call is a Describe, List, or Get. Nothing in the account changes. The AWS-managed `ReadOnlyAccess` policy covers all of them.

| Call | Permission | Used for |
| --- | --- | --- |
| `sts get-caller-identity` | none | the account number in the summary |
| `ec2 describe-network-interfaces`, `ec2 describe-addresses` | `ec2:DescribeNetworkInterfaces`, `ec2:DescribeAddresses` | your public addresses; EC2 |
| `s3api list-buckets` | `s3:ListAllMyBuckets` | S3 (buckets in the region) |
| `dynamodb list-tables` | `dynamodb:ListTables` | DynamoDB |
| `apigateway get-rest-apis`, `apigatewayv2 get-apis` | `apigateway:GET` | API Gateway |
| `efs describe-file-systems` | `elasticfilesystem:DescribeFileSystems` | EFS |
| `codebuild list-projects` | `codebuild:ListProjects` | CodeBuild |
| `kinesisvideo list-streams` | `kinesisvideo:ListStreams` | Kinesis Video Streams |
| `route53resolver list-resolver-endpoints` | `route53resolver:ListResolverEndpoints` | Route 53 Resolver |
| `cloudfront list-distributions` | `cloudfront:ListDistributions` | CloudFront and its origin-facing ranges |
| `route53 list-health-checks` | `route53:ListHealthChecks` | Route 53 health checkers |
| `globalaccelerator list-accelerators` | `globalaccelerator:ListAccelerators` | Global Accelerator |

Without network-interface access, `--mine` and `--mine resources` stop with an error. A service call the profile may not make leaves that service **not determined**, never "not in use", and the summary says so.

### What it cannot narrow

- **Services with no ranges of their own.** Lambda, SQS, SNS, STS, Secrets Manager and most other AWS APIs answer from the shared `AMAZON` pool. `--mine` leaves it out; add `--service AMAZON` to include it, or reach those services through VPC endpoints so no public AWS address is needed.
- **Edge services.** CloudFront, Route 53 health checks, and Global Accelerator reach your resources from AWS's worldwide edge, not from your region. When the account uses them, their ranges come from every region in your region's partition, plus `GLOBAL`.
- **Buckets and APIs you do not own.** The lookup sees the account's own resources. If your workloads call another account's S3 bucket or a public AWS API, add that service with `--service`.

## Options

| Option | Effect |
| --- | --- |
| `--region REGION` | Region to list; repeat for several. Default: the organization's region. |
| `--include-global` | Add `GLOBAL` ranges: CloudFront edge locations, Route 53, Global Accelerator and others that serve every region. |
| `--service SERVICE` | Only ranges used by this service, for example `EC2`, `S3`, `ROUTE53_HEALTHCHECKS`, `EC2_INSTANCE_CONNECT`. Repeatable, not case-sensitive. Default: all services. With `--mine`, adds to the services found in use. |
| `--mine [both\|resources\|services]` | Only what your AWS account uses: your resources' public IPs and the ranges of the services it uses (`both`, the default), or one of them. |
| `--aws-profile PROFILE` | AWS CLI profile for `--mine`. Default: `THREATLINT_AWS_PROFILE`, then `awsProfile` in `org.json`, then the AWS CLI default. |
| `--ip-version 4\|6\|all` | Address family. Default: `all`. |
| `--collapse` | Merge adjacent and nested prefixes into the fewest CIDRs. Each merged CIDR keeps every service of the prefixes inside it. |
| `--format text\|json\|csv` | `text` is one CIDR per line (default). |
| `--input FILE` | Read a saved copy of `ip-ranges.json` instead of downloading it, for offline or reproducible runs. |
| `-o, --output FILE` | Write to a file instead of standard output. |

AWS lists a prefix once for each service that uses it, and lists every prefix under `AMAZON` too. The output lists each prefix once, with all its services. Filtering by `--service` keeps a prefix when any of its services matches.

## Notes

- **Keep it current.** AWS updates these ranges often. Regenerate the list on a schedule rather than keeping a copy. `createDate` in the summary and the JSON output shows how fresh it is.
- **Errors are not empty lists.** A misspelled region or service fails with an error rather than producing an empty allowlist.
- **Corporate TLS inspection.** The download trusts your operating system's certificate store, as other Threatlint commands do, and honors `HTTPS_PROXY`. If the network blocks it, download `ip-ranges.json` another way and pass `--input`.
- **What is not included.** Without `--mine`, the list covers AWS's own public service ranges, not the Elastic IPs and other addresses your account holds; `--mine` adds those. Neither includes third-party services hosted on AWS.

**Next:** load shared settings and the organization region with [AWS Parameter Store](aws-parameters.md).
