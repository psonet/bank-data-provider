# bdp-misc

Utility crate for transaction categorization using Merchant Category Codes
(MCC). Provides a lookup table mapping ISO 18245 MCC codes to high-level
spending categories and a consumption classification function.

## Architecture

```mermaid
graph TD
    TSA["TransactionSyncAdapter<br/><i>bdp-sync-adapter</i>"]
    TX["Transaction domain type<br/><i>bdp-integration</i>"]
    MCC["MCC categorization<br/><i>bdp-misc</i>"]

    TSA --> TX
    TX -->|"is_consumption()"| MCC

    style MCC fill:#e1f5fe,stroke:#0288d1
```

## Exports

| Item | Description |
|------|-------------|
| `MccCategory` | High-level spending category enum (21 variants: Agriculture, Retail, Travel, ...) |
| `MccCode` | MCC code type wrapping the 4-digit ISO 18245 code |
| `MccQuery` | Trait for types that can provide an MCC code for lookup |
| `is_consumption(input)` | Returns `true` if the MCC code indicates a consumption transaction |

## Usage

```rust
use bank_data_provider_misc::category::{is_consumption, MccQuery};

// Any type implementing MccQuery can be classified
let consumption = is_consumption(&my_transaction);
```

The `is_consumption` function is used by the transaction domain type to
compute the `is_consumption` field, which determines whether a transaction
represents end-user spending versus transfers, fees, or other non-consumption
activity.

## Category List

The `MccCategory` enum covers: Agriculture, Automotive, BusinessServices,
Clothing, Construction, Digital, Education, Entertainment, Financial,
FoodDrink, Government, Healthcare, Media, Nonprofit, Professional,
RealEstate, Retail, Services, Transportation, Travel, and Utilities.
