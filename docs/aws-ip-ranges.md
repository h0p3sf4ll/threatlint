---
title: List AWS IP ranges for your region
description: Get every public IP range the AWS services in your region use, as an ingress and egress allowlist, from AWS's published ip-ranges.json.
---

:::info At a glance
- **What it's for:** Get every public IP range (ingress and egress) used by all AWS services in your region, for firewall rules, proxy allowlists, and egress reviews.
- **Who it's for:** Teams that allowlist AWS traffic or review what an application may reach.
- **Before you start:** Threatlint installed. No AWS sign-in is needed; the ranges are public.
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

## Options

| Option | Effect |
| --- | --- |
| `--region REGION` | Region to list; repeat for several. Default: the organization's region. |
| `--include-global` | Add `GLOBAL` ranges: CloudFront edge locations, Route 53, Global Accelerator and others that serve every region. |
| `--service SERVICE` | Only ranges used by this service, for example `EC2`, `S3`, `ROUTE53_HEALTHCHECKS`, `EC2_INSTANCE_CONNECT`. Repeatable, not case-sensitive. Default: all services. |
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
- **What is not included.** The list covers AWS's own public service ranges. It does not include Elastic IPs or other addresses you own in your AWS account, or the addresses of third-party services hosted on AWS.

**Next:** load shared settings and the organization region with [AWS Parameter Store](aws-parameters.md).
