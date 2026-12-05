# apple-ads-v5-sunset-check

Apple deprecated the **Apple Ads Campaign Management API (v5)** and **sunsets it on 26 January 2027**. The [Apple Ads Platform API](https://developer.apple.com/documentation/apple-ads-platform-api) replaces it. It's a new API, not a version bump: new base URL, `adAccountId` instead of `orgId`, top-level resources, `query` + `QueryRequest` instead of `find` + `Selector`, and new report requests and responses.

This free, read-only scanner finds what in your scripts, ETL jobs and tools still depends on v5.

```bash
git clone https://github.com/PrajwalSaggurthi/apple-ads-v5-sunset-check
python3 apple-ads-v5-sunset-check/asa_scan.py ./ads-tools
python3 apple-ads-v5-sunset-check/asa_scan.py ./ads-tools --json --fail-on high   # CI
```

```text
etl/asa_sync.py:2  HIGH  ASA_V5_BASE_URL  Deprecated Search Ads Campaign Management API host (api.searchads.apple.com) referenced.
etl/asa_sync.py:3  HIGH  ASA_ORGID_CONTEXT  Legacy X-AP-Context orgId header usage detected.
etl/asa_sync.py:4  MEDIUM  ASA_SELECTOR_BODY  Legacy v5 Selector construct (conditions/orderBy/sortOrder/operator enum) detected.
etl/asa_sync.py:8  MEDIUM  ASA_LEGACY_FIELD  Legacy v5 fields detected: 'adamId' -> promotedObjectId, 'dailyBudgetAmount' -> dailyBudget.value, ...
etl/asa_sync.py:9  MEDIUM  ASA_LEGACY_REPORT  Legacy v5 reporting path or field detected.
```

Python 3.9+, standard library only. It never prints matched lines, so tokens in your code stay out of CI logs. It skips symlinks, binaries, files over 2 MB and build folders. Field and report rules only fire in files that also reference the v5 API, so unrelated code with a `bidAmount` variable isn't flagged.

## What it finds

| Rule | Severity | Finds |
|---|---|---|
| `ASA_V5_BASE_URL` | high | `api.searchads.apple.com` |
| `ASA_ORGID_CONTEXT` | high | `X-AP-Context: orgId=...` (now `adAccountId=...`) |
| `ASA_SELECTOR_BODY` | medium | `conditions`, `orderBy`, `sortOrder`, `ASCENDING`, `STARTSWITH`... |
| `ASA_LEGACY_FIELD` | medium | `adamId`, `dailyBudgetAmount`, `countriesOrRegions`, `servingStatus`, `defaultBidAmount`, `bidAmount`... with the new name |
| `ASA_LEGACY_REPORT` | medium | `returnRowTotals`, `returnGrandTotals`, `reportingDataResponse`, `/reports/campaigns`... |
| `ASA_LEGACY_RESPONSE` | low | reading `data`, `totalResults`, `startIndex`, `itemsPerPage`, `messageCode` |

## What changes (from Apple's docs)

| | v5 | Platform API |
|---|---|---|
| Base URL | `https://api.searchads.apple.com/api/v5` | `https://api.ads.apple.com/v1` |
| Context header | `X-AP-Context: orgId={orgId}` | `X-AP-Context: adAccountId={adAccountId}` (find yours with `GET /v1/acls`) |
| Search | `POST .../find` with `Selector` | `POST .../query` with `QueryRequest` (`filters`, `sorting`, `pagination`) |
| Nesting | `/campaigns/{id}/adgroups/{id}/targetingkeywords` | top-level `/v1/keywords` with `adGroupId` filter |
| List response | `data`, `pagination.totalResults` | `result`, `pagination.totalCount` (with `fetchTotalCount`) |
| Reports | `/reports/campaigns/{campaignId}/keywords` | `/v1/reports/apps/keywords/query` with a required `campaignId` filter |

## Full migration kit

The [Apple Ads Campaign Management API to Platform API Migration Kit](https://payhip.com/b/e75Lf) maps all 73 v5 endpoints to their Platform API equivalents. It also translates your existing Selectors and report requests, checking them against Apple's filterable-field and operator tables. It includes a small client that handles the new context header, paging and Apple's rate-limit headers, plus a field map and step-by-step guide.

## Limits

Text matching: URLs or field names built at runtime can be missed. Independent project, not affiliated with Apple.

MIT licensed.

## Other dated API shutdowns

The [API Sunset Tracker](https://prajwalsaggurthi.github.io/api-sunset-tracker/) lists every dated shutdown we track (OpenAI, Google, Shopify, Apple, Microsoft), each with its vendor source and a free scanner.
