use std::fmt;
use std::sync::LazyLock;

/// High-level spending category for an MCC code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MccCategory {
    Agriculture,
    Automotive,
    BusinessServices,
    Clothing,
    Construction,
    Digital,
    Education,
    Entertainment,
    Financial,
    FoodDrink,
    Government,
    Healthcare,
    Media,
    Nonprofit,
    Professional,
    RealEstate,
    Retail,
    Services,
    Transportation,
    Travel,
    Utilities,
}

impl fmt::Display for MccCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            MccCategory::Agriculture => "agriculture",
            MccCategory::Automotive => "automotive",
            MccCategory::BusinessServices => "business_services",
            MccCategory::Clothing => "clothing",
            MccCategory::Construction => "construction",
            MccCategory::Digital => "digital",
            MccCategory::Education => "education",
            MccCategory::Entertainment => "entertainment",
            MccCategory::Financial => "financial",
            MccCategory::FoodDrink => "food_drink",
            MccCategory::Government => "government",
            MccCategory::Healthcare => "healthcare",
            MccCategory::Media => "media",
            MccCategory::Nonprofit => "nonprofit",
            MccCategory::Professional => "professional",
            MccCategory::RealEstate => "real_estate",
            MccCategory::Retail => "retail",
            MccCategory::Services => "services",
            MccCategory::Transportation => "transportation",
            MccCategory::Travel => "travel",
            MccCategory::Utilities => "utilities",
        };
        f.write_str(s)
    }
}

/// A single Merchant Category Code entry.
#[derive(Debug, Clone, Copy)]
pub struct MccCode {
    /// The 4-digit MCC number (0000–9999).
    pub code: u16,
    /// Human-readable description.
    pub description: &'static str,
    /// Whether this MCC represents personal consumption spending.
    pub is_consumption: bool,
    /// High-level category.
    pub category: MccCategory,
}

/// Sorted lookup table containing 726 MCC entries.
pub static MCC_TABLE: [MccCode; 726] = [
    MccCode {
        code: 742,
        description: "Veterinary Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 743,
        description: "Wine Producers",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 744,
        description: "Champagne Producers",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 763,
        description: "Agricultural Cooperatives",
        is_consumption: false,
        category: MccCategory::Agriculture,
    },
    MccCode {
        code: 780,
        description: "Landscaping and Horticultural Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 1520,
        description: "General Contractors - Residential and Commercial",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1711,
        description: "Heating Plumbing and Air Conditioning Contractors",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1731,
        description: "Electrical Contractors",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1740,
        description: "Masonry Stonework Tile Setting Plastering and Insulation Contractors",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1750,
        description: "Carpentry Contractors",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1761,
        description: "Roofing Siding and Sheet Metal Work Contractors",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1771,
        description: "Concrete Work Contractors",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 1799,
        description: "Special Trade Contractors (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 2741,
        description: "Miscellaneous Publishing and Printing",
        is_consumption: true,
        category: MccCategory::Media,
    },
    MccCode {
        code: 2791,
        description: "Typesetting Plate Making and Related Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 2842,
        description: "Specialty Cleaning Preparations",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 3000,
        description: "United Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3001,
        description: "American Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3002,
        description: "Pan American World Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3003,
        description: "Eurofly",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3004,
        description: "Dragon Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3005,
        description: "British Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3006,
        description: "Japan Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3007,
        description: "Air France",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3008,
        description: "Lufthansa",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3009,
        description: "Air Canada",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3010,
        description: "KLM Royal Dutch Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3011,
        description: "Aeroflot",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3012,
        description: "Qantas",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3013,
        description: "Alitalia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3014,
        description: "Saudi Arabian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3015,
        description: "Swiss International Air Lines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3016,
        description: "SAS Scandinavian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3017,
        description: "South African Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3018,
        description: "Varig Brazilian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3019,
        description: "Germanwings",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3020,
        description: "Air India",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3021,
        description: "Air Algerie",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3022,
        description: "EgyptAir",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3023,
        description: "Olympic Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3024,
        description: "Middle East Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3025,
        description: "Kenya Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3026,
        description: "Emirates Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3027,
        description: "Union de Transports Aeriens",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3028,
        description: "Air Malta",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3029,
        description: "Sabena Belgian World Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3030,
        description: "Aerolineas Argentinas",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3031,
        description: "Ansett Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3032,
        description: "Philippine Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3033,
        description: "Mexicana Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3034,
        description: "AeroMexico",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3035,
        description: "Pakistan International Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3036,
        description: "China Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3037,
        description: "Cathay Pacific",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3038,
        description: "Korean Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3039,
        description: "Air Lanka",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3040,
        description: "Finnair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3041,
        description: "Aer Lingus",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3042,
        description: "Air Pacific",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3043,
        description: "Braathens SAFE",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3044,
        description: "Indian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3045,
        description: "Jugoslavenski Aerotransport",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3046,
        description: "AeroLloyd",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3047,
        description: "Garuda Indonesia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3048,
        description: "Iberia Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3049,
        description: "Austrian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3050,
        description: "Avianca",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3051,
        description: "Lanchile Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3052,
        description: "Copa Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3053,
        description: "Icelandair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3054,
        description: "TAP Air Portugal",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3055,
        description: "TACA International Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3056,
        description: "Ethiopian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3057,
        description: "Vietnam Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3058,
        description: "Turkish Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3059,
        description: "El Al Israel Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3060,
        description: "Gulf Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3061,
        description: "Thai International Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3062,
        description: "Ryanair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3063,
        description: "easyJet",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3064,
        description: "Edgar Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3065,
        description: "LOT Polish Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3066,
        description: "Malev Hungarian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3067,
        description: "Aero Peru",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3068,
        description: "Air New Zealand",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3069,
        description: "Air Vanuatu",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3070,
        description: "Virgin Atlantic",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3071,
        description: "Mexicana Interjet",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3072,
        description: "Cebu Pacific Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3073,
        description: "AirAsia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3074,
        description: "WestJet Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3075,
        description: "Singapore Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3076,
        description: "Aeromexico",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3077,
        description: "Norwegian Air Shuttle",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3078,
        description: "Jetstar Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3079,
        description: "Spirit Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3080,
        description: "Allegiant Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3081,
        description: "EVA Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3082,
        description: "Frontier Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3083,
        description: "Cuba de Aviacion",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3084,
        description: "Royal Jordanian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3085,
        description: "China Southern Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3086,
        description: "China Eastern Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3087,
        description: "Air China",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3088,
        description: "Korean Air Lines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3089,
        description: "Hainan Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3090,
        description: "Wideroes Flyveselskap",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3094,
        description: "Zambia Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3096,
        description: "Air Zimbabwe",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3097,
        description: "TAP Portugal",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3098,
        description: "TAAG Angola Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3099,
        description: "Sunworld International Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3100,
        description: "Malaysian Airline System",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3102,
        description: "Iberia Airlines of Spain",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3103,
        description: "Garuda Indonesia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3106,
        description: "Braathens SAFE",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3110,
        description: "Wings Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3111,
        description: "British Midland",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3117,
        description: "Venezolana Internacional de Aviacion",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3125,
        description: "TAN Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3126,
        description: "Talair Pty Ltd",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3127,
        description: "TACA International Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3129,
        description: "Surinam Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3130,
        description: "Sunworld International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3131,
        description: "VLM Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3132,
        description: "Frontier Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3133,
        description: "Sunbelt Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3135,
        description: "Sudan Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3136,
        description: "Qatar Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3137,
        description: "Singleton Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3138,
        description: "Simmons Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3141,
        description: "Southwest Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3143,
        description: "Scenic Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3144,
        description: "Virgin Australia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3145,
        description: "San Juan Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3146,
        description: "Luxair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3148,
        description: "Air Littoral",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3151,
        description: "Air Zaire",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3154,
        description: "Air BC",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3156,
        description: "Czech Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3159,
        description: "PBA Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3161,
        description: "All Nippon Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3164,
        description: "Norontair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3165,
        description: "New York Helicopter",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3167,
        description: "Aero Continente",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3170,
        description: "Mount Cook Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3171,
        description: "Canadian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3172,
        description: "Nation Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3174,
        description: "Jetblue Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3175,
        description: "Middle East Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3176,
        description: "Metrojet",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3177,
        description: "Airtran Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3178,
        description: "Mesa Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3180,
        description: "Westcoast Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3181,
        description: "Malmo Aviation",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3182,
        description: "LOT Polish Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3183,
        description: "Linjeflyg",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3184,
        description: "Laker Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3185,
        description: "LAV Linea Aeropostal Venezolana",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3186,
        description: "LAB Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3187,
        description: "Tyrolean Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3188,
        description: "Virgin Express",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3190,
        description: "Jugoslovenski Aerotransport",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3191,
        description: "Island Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3192,
        description: "Iran Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3193,
        description: "Indian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3196,
        description: "Hawaiian Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3197,
        description: "Havasu Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3200,
        description: "Fuji Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3203,
        description: "Golden Pacific Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3204,
        description: "Freedom Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3206,
        description: "China Northwest Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3211,
        description: "Norwegian Air Shuttle",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3212,
        description: "Dominicana de Aviacion",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3213,
        description: "Malev",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3215,
        description: "Dan Air Services",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3216,
        description: "Cumberland Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3217,
        description: "CSA Czech Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3218,
        description: "Crown Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3219,
        description: "Copa Panama",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3220,
        description: "Compania Faucett",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3221,
        description: "Transportes Aereos Nacionales",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3222,
        description: "Command Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3223,
        description: "Comair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3226,
        description: "Skyways Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3228,
        description: "Cayman Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3229,
        description: "Saeta Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3231,
        description: "SAHSA Servicios Aereos",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3233,
        description: "Capitol Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3234,
        description: "Caribbean Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3235,
        description: "Brockway Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3236,
        description: "Air Arabia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3238,
        description: "Bemidji Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3239,
        description: "Bar Harbor Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3240,
        description: "Bahamasair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3241,
        description: "Aviateca",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3242,
        description: "Avensa",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3243,
        description: "Austrian Air Services",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3244,
        description: "ACES Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3245,
        description: "Aerolineas Centrales",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3246,
        description: "Aeronaves de Mexico",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3247,
        description: "Aeropelican Air Services",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3248,
        description: "Aerostar Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3249,
        description: "Alabama Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3251,
        description: "Aloha Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3252,
        description: "ALM Antillean Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3253,
        description: "America West Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3254,
        description: "US Air Shuttle",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3256,
        description: "Alaska Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3259,
        description: "American Trans Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3260,
        description: "Spirit Airlines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3261,
        description: "Air China",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3262,
        description: "Reno Air",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3263,
        description: "Aero Servicio Carabobo",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3266,
        description: "Air Seychelles",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3267,
        description: "Air Panama",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3280,
        description: "Air Jamaica",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3282,
        description: "Air Djibouti",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3284,
        description: "Aero Virgin Islands",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3285,
        description: "Aero Peru",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3286,
        description: "Aerolineas Argentinas",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3287,
        description: "Aero Coach Aviation",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3292,
        description: "Condor",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3293,
        description: "Crossair",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3294,
        description: "Air Inter",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3295,
        description: "Adria Airways",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3296,
        description: "Airborne Express",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3297,
        description: "ASA Delta Connection",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3298,
        description: "Air Mauritius",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3299,
        description: "Air Macau",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3351,
        description: "Affiliated Auto Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3352,
        description: "American International Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3353,
        description: "Brooks Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3354,
        description: "Action Auto Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3355,
        description: "Sixt Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3357,
        description: "Hertz",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3359,
        description: "Payless Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3360,
        description: "Snappy Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3361,
        description: "Airways Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3362,
        description: "Altra Auto Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3364,
        description: "Agency Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3366,
        description: "Budget Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3368,
        description: "Holiday Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3370,
        description: "Rent-A-Wreck",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3374,
        description: "Accent Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3376,
        description: "Ajax Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3380,
        description: "Triangle Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3381,
        description: "Europcar",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3385,
        description: "Tropical Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3386,
        description: "Showcase Rental Cars",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3387,
        description: "Alamo Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3388,
        description: "Merchants Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3389,
        description: "Avis Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3390,
        description: "Dollar Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3391,
        description: "Europe by Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3393,
        description: "National Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3394,
        description: "Kemwel Group",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3395,
        description: "Thrifty Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3396,
        description: "Tilden Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3398,
        description: "Econo-Car Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3400,
        description: "Auto Host Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3405,
        description: "Enterprise Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3409,
        description: "General Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3412,
        description: "A-1 Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3414,
        description: "Godfrey National",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3420,
        description: "Ansa International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3421,
        description: "Allstate Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3423,
        description: "Avcar Avis",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3425,
        description: "Automate Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3427,
        description: "Avon Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3428,
        description: "Carey Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3429,
        description: "Insurance Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3430,
        description: "Major Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3431,
        description: "Replacement Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3432,
        description: "Reserve Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3433,
        description: "Ugly Duckling Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3434,
        description: "USA Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3435,
        description: "Value Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3436,
        description: "Autohansa Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3437,
        description: "Cite Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3438,
        description: "Interent Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3439,
        description: "Milleville Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3441,
        description: "Advantage Rent-A-Car",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3501,
        description: "Holiday Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3502,
        description: "Best Western Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3503,
        description: "Sheraton Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3504,
        description: "Hilton Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3505,
        description: "Forte Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3506,
        description: "Golden Tulip Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3507,
        description: "Friendship Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3508,
        description: "Quality Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3509,
        description: "Marriott Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3510,
        description: "Days Inn",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3511,
        description: "Arabella Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3512,
        description: "InterContinental Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3513,
        description: "Westin Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3514,
        description: "Amerihost Properties",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3515,
        description: "Rodeway Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3516,
        description: "La Quinta Motor Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3517,
        description: "Americana Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3518,
        description: "Sol Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3519,
        description: "Pullman Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3520,
        description: "Meridien Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3521,
        description: "Royal Lahaina Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3522,
        description: "Tokyo Hotel",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3523,
        description: "Peninsula Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3524,
        description: "Welcomgroup Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3525,
        description: "Dunfey Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3526,
        description: "Prince Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3527,
        description: "Downtowner Passport Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3528,
        description: "Red Lion Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3529,
        description: "CP Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3530,
        description: "Renaissance Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3531,
        description: "Kauai Coconut Beach Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3532,
        description: "Royal Kona Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3533,
        description: "Hawaiian Pacific Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3534,
        description: "Hilton Hotels International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3535,
        description: "Hilton International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3536,
        description: "AMFAC Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3537,
        description: "ANA Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3538,
        description: "Concorde Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3539,
        description: "Summerfield Suites Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3540,
        description: "Iberotel Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3541,
        description: "Hotel Okura",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3542,
        description: "Royal Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3543,
        description: "Four Seasons Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3544,
        description: "Ciga Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3545,
        description: "Shangri-La Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3546,
        description: "Pacific Plaza Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3548,
        description: "Hoteles Melia",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3549,
        description: "Auberge des Gouverneurs",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3550,
        description: "Regal Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3551,
        description: "Mirage Hotel Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3552,
        description: "Coast Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3553,
        description: "Park Inns International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3554,
        description: "Pinehurst Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3555,
        description: "Treasure Island Hotel Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3556,
        description: "Barton Creek Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3557,
        description: "Manhattan East Suite Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3558,
        description: "Jolly Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3559,
        description: "Candlewood Suites",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3560,
        description: "Aladdin Resort Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3561,
        description: "Golden Nugget",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3562,
        description: "Comfort Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3563,
        description: "Journey End Motels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3564,
        description: "Sam Town Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3565,
        description: "Relax Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3566,
        description: "Garden Place Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3567,
        description: "Soho Grand Hotel",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3568,
        description: "Ladbroke Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3569,
        description: "Tribeca Grand Hotel",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3570,
        description: "Forum Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3571,
        description: "Grand Wailea Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3572,
        description: "Miyako Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3573,
        description: "Sandman Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3574,
        description: "Venture Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3575,
        description: "Vagabond Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3576,
        description: "La Quinta Inns",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3577,
        description: "Mandarin Oriental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3578,
        description: "Frankenmuth Bavarian Inn",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3579,
        description: "Hotel Mercure",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3580,
        description: "Hotel del Coronado",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3581,
        description: "Delta Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3582,
        description: "California Hotel Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3583,
        description: "Radisson Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3584,
        description: "Princess Hotels International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3585,
        description: "Hungar Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3586,
        description: "Sokos Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3587,
        description: "Doral Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3588,
        description: "Helmsley Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3589,
        description: "Doral Golf Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3590,
        description: "Fairmont Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3591,
        description: "Sonesta Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3592,
        description: "Omni Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3593,
        description: "Cunard Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3594,
        description: "Arizona Biltmore",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3595,
        description: "Hospitality International Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3596,
        description: "Wynn Las Vegas",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3597,
        description: "Riverside Resort Hotel Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3598,
        description: "Regent International Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3599,
        description: "Pannonia Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3600,
        description: "Saddlebrook Resort Tampa",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3601,
        description: "Tradewinds Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3603,
        description: "Noah Ark Hotels International",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3604,
        description: "Hilton Garden Inn",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3607,
        description: "Fontainebleau Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3608,
        description: "Gaylord Entertainment Hotel",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3609,
        description: "Wynn Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3612,
        description: "Movenpick Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3613,
        description: "Microtel Inn Suites",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3615,
        description: "Travelodge",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3617,
        description: "Divi Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3618,
        description: "Canyon Ranch",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3619,
        description: "MGM Grand Hotel",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3620,
        description: "Palazzo Resort Hotel Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3621,
        description: "Accor Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3622,
        description: "Extended Stay America",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3623,
        description: "Dorint Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3624,
        description: "Meridien Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3625,
        description: "Aloft Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3626,
        description: "Aria Resort Casino",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3627,
        description: "Hale Koa Hotel",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3628,
        description: "Regent Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3629,
        description: "Element Hotels by Westin",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3630,
        description: "Hoteles Camino Real",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3631,
        description: "Bellagio",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3632,
        description: "Four Points Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3633,
        description: "Homestead Suites",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3634,
        description: "Cosmopolitan of Las Vegas",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3635,
        description: "Hoteles Fiesta Americana",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3636,
        description: "Vdara Hotel Spa",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3637,
        description: "Pousadas de Portugal",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3638,
        description: "Aman Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3639,
        description: "Kempinski Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3640,
        description: "Baglioni Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3641,
        description: "Royalton Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3642,
        description: "Morgans Hotel Group",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3643,
        description: "SBE Entertainment Group",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3644,
        description: "Hotel Presidente",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3645,
        description: "Mandalay Bay Resort",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3646,
        description: "Fiesta Americana Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3647,
        description: "EDITION Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3648,
        description: "Auberge Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3649,
        description: "Jumeirah Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3650,
        description: "Montage Hotels Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3651,
        description: "Langham Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3652,
        description: "SLS Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3653,
        description: "Gale Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3654,
        description: "Corinthia Hotels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 3699,
        description: "Miscellaneous Hotels and Motels",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 4011,
        description: "Railroads",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4111,
        description: "Local and Suburban Commuter Passenger Transportation",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4112,
        description: "Passenger Railways",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4119,
        description: "Ambulance Services",
        is_consumption: false,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 4121,
        description: "Taxicabs and Rideshares",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4131,
        description: "Bus Lines",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4214,
        description: "Motor Freight Carriers and Trucking",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 4215,
        description: "Courier Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 4225,
        description: "Public Warehousing and Storage",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 4411,
        description: "Cruise Lines",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 4457,
        description: "Boat Rentals and Leasing",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 4468,
        description: "Marinas Marine Service and Supplies",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 4511,
        description: "Airlines Air Carriers",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 4582,
        description: "Airports Flying Fields and Airport Terminals",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 4722,
        description: "Travel Agencies and Tour Operators",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 4723,
        description: "Package Tour Operators",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 4784,
        description: "Tolls and Bridge Fees",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4789,
        description: "Transportation Services (Not Elsewhere Classified)",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 4812,
        description: "Telecommunication Equipment and Telephone Sales",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 4814,
        description: "Telecommunication Services",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 4815,
        description: "Monthly Summary Telephone Charges",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 4816,
        description: "Computer Network Information Services",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 4821,
        description: "Telegraph Services",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 4829,
        description: "Wire Transfers Money Orders",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 4899,
        description: "Cable Satellite and Other Pay Television and Radio Services",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 4900,
        description: "Utilities Electric Gas Heating Oil Water",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 5013,
        description: "Motor Vehicle Supplies and New Parts",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5021,
        description: "Office and Commercial Furniture",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5039,
        description: "Construction Materials (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 5044,
        description: "Photographic Photocopy Microfilm Equipment and Supplies",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5045,
        description: "Computers and Computer Peripheral Equipment",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5046,
        description: "Commercial Equipment (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5047,
        description: "Dental Laboratory Medical Ophthalmic Hospital Equipment",
        is_consumption: false,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 5051,
        description: "Metal Service Centers",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5065,
        description: "Electrical Parts and Equipment",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5072,
        description: "Hardware Equipment and Supplies",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5074,
        description: "Plumbing and Heating Equipment and Supplies",
        is_consumption: false,
        category: MccCategory::Construction,
    },
    MccCode {
        code: 5085,
        description: "Industrial Supplies (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5094,
        description: "Precious Stones and Metals Watches and Jewelry",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5099,
        description: "Durable Goods (Not Elsewhere Classified)",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5111,
        description: "Stationery Office Supplies Printing and Writing Paper",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5122,
        description: "Drugs Drug Proprietaries and Druggist Sundries",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5131,
        description: "Piece Goods Notions and Other Dry Goods",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5137,
        description: "Uniforms and Commercial Clothing",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5139,
        description: "Commercial Footwear",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5169,
        description: "Chemicals and Allied Products (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5172,
        description: "Petroleum and Petroleum Products",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5192,
        description: "Books Periodicals and Newspapers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5193,
        description: "Florists Supplies Nursery Stock and Flowers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5198,
        description: "Paints Varnishes and Supplies",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5199,
        description: "Nondurable Goods (Not Elsewhere Classified)",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5200,
        description: "Home Supply Warehouse Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5211,
        description: "Lumber and Building Materials Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5231,
        description: "Glass Paint and Wallpaper Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5251,
        description: "Hardware Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5261,
        description: "Nurseries and Lawn and Garden Supply Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5271,
        description: "Mobile Home Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5300,
        description: "Wholesale Clubs",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5309,
        description: "Duty Free Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5310,
        description: "Discount Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5311,
        description: "Department Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5331,
        description: "Variety Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5399,
        description: "Miscellaneous General Merchandise",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5411,
        description: "Grocery Stores and Supermarkets",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5422,
        description: "Freezer and Locker Meat Provisioners",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5441,
        description: "Candy Nut and Confectionery Stores",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5451,
        description: "Dairy Products Stores",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5462,
        description: "Bakeries",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5499,
        description: "Miscellaneous Food Stores",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5511,
        description: "Car and Truck Dealers (New and Used) Sales Service Repairs Parts and Leasing",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5521,
        description: "Car and Truck Dealers (Used Only) Sales Service Repairs Parts and Leasing",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5531,
        description: "Auto and Home Supply Stores",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5532,
        description: "Automotive Tire Stores",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5533,
        description: "Automotive Parts and Accessories Stores",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5541,
        description: "Service Stations (with or without Ancillary Services)",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5542,
        description: "Automated Fuel Dispensers",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 5551,
        description: "Boat Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5561,
        description: "Camper Recreational and Utility Trailer Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5571,
        description: "Motorcycle Shops and Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5592,
        description: "Motor Home Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5598,
        description: "Snowmobile Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5599,
        description: "Miscellaneous Automotive Aircraft and Farm Equipment Dealers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5611,
        description: "Mens and Boys Clothing and Accessories Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5621,
        description: "Womens Ready-to-Wear Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5631,
        description: "Womens Accessory and Specialty Shops",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5641,
        description: "Childrens and Infants Wear Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5651,
        description: "Family Clothing Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5655,
        description: "Sports and Riding Apparel Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5661,
        description: "Shoe Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5681,
        description: "Furriers and Fur Shops",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5691,
        description: "Mens and Womens Clothing Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5697,
        description: "Tailors Seamstresses Mending and Alterations",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5698,
        description: "Wig and Toupee Stores",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5699,
        description: "Miscellaneous Apparel and Accessory Shops",
        is_consumption: true,
        category: MccCategory::Clothing,
    },
    MccCode {
        code: 5712,
        description: "Furniture Home Furnishings and Equipment Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5713,
        description: "Floor Covering Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5714,
        description: "Drapery Window Covering and Upholstery Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5718,
        description: "Fireplace Fireplace Screens and Accessories Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5719,
        description: "Miscellaneous Home Furnishing Specialty Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5722,
        description: "Household Appliance Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5732,
        description: "Electronics Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5733,
        description: "Music Stores Musical Instruments Pianos and Sheet Music",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5734,
        description: "Computer Software Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5735,
        description: "Record Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5811,
        description: "Caterers",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5812,
        description: "Eating Places and Restaurants",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5813,
        description: "Drinking Places Bars Taverns Nightclubs Cocktail Lounges and Discotheques",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5814,
        description: "Fast Food Restaurants",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5815,
        description: "Digital Goods Media Books Movies Music",
        is_consumption: true,
        category: MccCategory::Digital,
    },
    MccCode {
        code: 5816,
        description: "Digital Goods Games",
        is_consumption: true,
        category: MccCategory::Digital,
    },
    MccCode {
        code: 5817,
        description: "Digital Goods Applications (Excluding Games)",
        is_consumption: true,
        category: MccCategory::Digital,
    },
    MccCode {
        code: 5818,
        description: "Digital Goods Large Digital Goods Merchant",
        is_consumption: true,
        category: MccCategory::Digital,
    },
    MccCode {
        code: 5912,
        description: "Drug Stores and Pharmacies",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 5921,
        description: "Package Stores Beer Wine and Liquor",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 5931,
        description: "Used Merchandise and Secondhand Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5932,
        description: "Antique Shops",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5933,
        description: "Pawn Shops",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5935,
        description: "Wrecking and Salvage Yards",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 5937,
        description: "Antique Reproductions",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5940,
        description: "Bicycle Shops Sales and Service",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5941,
        description: "Sporting Goods Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5942,
        description: "Book Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5943,
        description: "Stationery Stores Office and School Supply Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5944,
        description: "Jewelry Stores Watches Clocks and Silverware Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5945,
        description: "Hobby Toy and Game Shops",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5946,
        description: "Camera and Photographic Supply Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5947,
        description: "Gift Card Novelty and Souvenir Shops",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5948,
        description: "Luggage and Leather Goods Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5949,
        description: "Sewing Needlework Fabric and Piece Goods Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5950,
        description: "Glassware and Crystal Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5960,
        description: "Direct Marketing Insurance Services",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 5962,
        description: "Direct Marketing Travel Related Arrangement Services",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 5963,
        description: "Door-to-Door Sales",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5964,
        description: "Direct Marketing Catalog Merchant",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5965,
        description: "Direct Marketing Combination Catalog and Retail Merchant",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5966,
        description: "Direct Marketing Outbound Telemarketing Merchant",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5967,
        description: "Direct Marketing Inbound Teleservices Merchant",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5968,
        description: "Direct Marketing Subscription",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5969,
        description: "Direct Marketing Other Direct Marketers",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5970,
        description: "Artists Supply and Craft Shops",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5971,
        description: "Art Dealers and Galleries",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5972,
        description: "Stamp and Coin Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5973,
        description: "Religious Goods Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5975,
        description: "Hearing Aids Sales Service and Supply",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 5976,
        description: "Orthopedic Goods Prosthetic Devices",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 5977,
        description: "Cosmetic Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5978,
        description: "Typewriter Stores Sales Rental Service",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5983,
        description: "Fuel Dealers Non Automotive",
        is_consumption: true,
        category: MccCategory::Utilities,
    },
    MccCode {
        code: 5992,
        description: "Florists",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5993,
        description: "Cigar Stores and Stands",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5994,
        description: "News Dealers and Newsstands",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5995,
        description: "Pet Shops Pet Food and Supplies",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5996,
        description: "Swimming Pools Sales Service and Supplies",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5997,
        description: "Electric Razor Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5998,
        description: "Tent and Awning Shops",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 5999,
        description: "Miscellaneous and Specialty Retail Stores",
        is_consumption: true,
        category: MccCategory::Retail,
    },
    MccCode {
        code: 6010,
        description: "Financial Institutions Manual Cash Disbursements",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6011,
        description: "Financial Institutions Automated Cash Disbursements",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6012,
        description: "Financial Institutions Merchandise and Services",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6050,
        description: "Quasi Cash Financial Institutions",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6051,
        description: "Non-Financial Institutions Foreign Currency Money Orders",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6211,
        description: "Security Brokers and Dealers",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6300,
        description: "Insurance Sales Underwriting and Premiums",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6381,
        description: "Insurance Premiums",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6399,
        description: "Insurance Not Elsewhere Classified",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6513,
        description: "Real Estate Agents and Managers Rentals",
        is_consumption: false,
        category: MccCategory::RealEstate,
    },
    MccCode {
        code: 6529,
        description: "Remote Stored Value Load Financial Institutions",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6530,
        description: "Remote Stored Value Load Merchant",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6536,
        description: "MoneySend Intracountry",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6537,
        description: "MoneySend Intercountry",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6538,
        description: "MoneySend Funding",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 6540,
        description: "POI Funding Transactions",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 7011,
        description: "Lodging Hotels Motels Resorts",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 7012,
        description: "Timeshares",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 7032,
        description: "Sporting and Recreational Camps",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7033,
        description: "Campgrounds and Trailer Parks",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 7210,
        description: "Laundry Cleaning and Garment Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7211,
        description: "Laundry Services Family and Commercial",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7216,
        description: "Dry Cleaners",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7217,
        description: "Carpet and Upholstery Cleaning",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7221,
        description: "Photographic Studios",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7230,
        description: "Beauty and Barber Shops",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7251,
        description: "Shoe Repair Shops Hat Cleaning Shops and Shoe Shine Parlors",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7261,
        description: "Funeral Services and Crematories",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7273,
        description: "Dating and Escort Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7276,
        description: "Tax Preparation Services",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 7277,
        description: "Counseling Services Debt Marriage Personal",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7278,
        description: "Buying and Shopping Services and Clubs",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7280,
        description: "Hospital and Cleaning Management",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7295,
        description: "Babysitting Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7296,
        description: "Clothing Rental Costumes Uniforms and Formal Wear",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7297,
        description: "Massage Parlors",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7298,
        description: "Health and Beauty Spas",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7299,
        description: "Miscellaneous Recreation Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7311,
        description: "Advertising Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7321,
        description: "Consumer Credit Reporting Agencies",
        is_consumption: false,
        category: MccCategory::Financial,
    },
    MccCode {
        code: 7332,
        description: "Blueprinting and Photocopying Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7333,
        description: "Commercial Photography Art and Graphics",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7338,
        description: "Quick Copy Reproduction and Blueprinting",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7339,
        description: "Stenographic and Secretarial Support Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7342,
        description: "Exterminating and Disinfecting Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7349,
        description: "Cleaning Maintenance and Janitorial Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7361,
        description: "Employment Agencies and Temporary Help Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7372,
        description: "Computer Programming Data Processing and Integrated Systems Design Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7375,
        description: "Information Retrieval Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7379,
        description: "Computer Maintenance Repair and Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7392,
        description: "Management Consulting and Public Relations Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7393,
        description: "Detective Agencies Protective Agencies and Security Services",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7394,
        description: "Equipment Furniture and Appliance Rental and Leasing",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7395,
        description: "Photofinishing Laboratories Photo Developing",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7399,
        description: "Business Services (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7511,
        description: "Truck Stop",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7512,
        description: "Car Rental",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 7513,
        description: "Truck and Utility Trailer Rentals",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7519,
        description: "Motor Home and Recreational Vehicle Rentals",
        is_consumption: true,
        category: MccCategory::Travel,
    },
    MccCode {
        code: 7523,
        description: "Parking Lots and Garages",
        is_consumption: true,
        category: MccCategory::Transportation,
    },
    MccCode {
        code: 7531,
        description: "Automotive Body Repair Shops",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7534,
        description: "Tire Retreading and Repair Shops",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7535,
        description: "Automotive Paint Shops",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7538,
        description: "Automotive Service Shops (Non-Dealer)",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7542,
        description: "Car Washes",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7549,
        description: "Towing Services",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 7622,
        description: "Electronics Repair Shops",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7623,
        description: "Air Conditioning and Refrigeration Repair Shops",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7629,
        description: "Electrical and Small Appliance Repair Shops",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7631,
        description: "Watch Clock and Jewelry Repair",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7641,
        description: "Furniture Reupholstery Repair and Refinishing",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7692,
        description: "Welding Repair",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7699,
        description: "Miscellaneous Repair Shops and Related Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7780,
        description: "Landscaping Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 7800,
        description: "Government-Owned Lotteries",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7801,
        description: "Internet Gambling",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7802,
        description: "Government-Licensed Horse Dog Racing",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7829,
        description: "Motion Picture and Video Tape Production and Distribution",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 7832,
        description: "Motion Picture Theaters",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7841,
        description: "Video Tape Rental Stores",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7911,
        description: "Dance Halls Studios and Schools",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7922,
        description: "Theatrical Producers and Ticket Agencies",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7929,
        description: "Bands Orchestras and Miscellaneous Entertainers",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7932,
        description: "Billiard and Pool Establishments",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7933,
        description: "Bowling Alleys",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7941,
        description:
            "Commercial Sports Professional Sports Clubs Athletic Fields and Sports Promoters",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7991,
        description: "Tourist Attractions and Exhibits",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7992,
        description: "Public Golf Courses",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7993,
        description: "Video Amusement Game Supplies",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7994,
        description: "Video Game Arcades and Establishments",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7995,
        description:
            "Betting including Lottery Tickets Casino Gaming Chips Off-Track Betting and Wagers",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7996,
        description: "Amusement Parks Circuses Carnivals and Fortune Tellers",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7997,
        description: "Membership Clubs Country Clubs and Private Golf Courses",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7998,
        description: "Aquariums Seaquariums and Dolphinariums",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 7999,
        description: "Recreation Services (Not Elsewhere Classified)",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 8011,
        description: "Doctors and Physicians (Not Elsewhere Classified)",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8021,
        description: "Dentists and Orthodontists",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8031,
        description: "Osteopathic Physicians",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8041,
        description: "Chiropractors",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8042,
        description: "Optometrists and Ophthalmologists",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8043,
        description: "Opticians Optical Goods and Eyeglasses",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8049,
        description: "Podiatrists and Chiropodists",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8050,
        description: "Nursing and Personal Care Facilities",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8062,
        description: "Hospitals",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8071,
        description: "Medical and Dental Laboratories",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8099,
        description: "Medical Services and Health Practitioners (Not Elsewhere Classified)",
        is_consumption: true,
        category: MccCategory::Healthcare,
    },
    MccCode {
        code: 8111,
        description: "Legal Services and Attorneys",
        is_consumption: false,
        category: MccCategory::Professional,
    },
    MccCode {
        code: 8211,
        description: "Elementary and Secondary Schools",
        is_consumption: false,
        category: MccCategory::Education,
    },
    MccCode {
        code: 8220,
        description: "Colleges Universities Professional Schools and Junior Colleges",
        is_consumption: false,
        category: MccCategory::Education,
    },
    MccCode {
        code: 8241,
        description: "Correspondence Schools",
        is_consumption: false,
        category: MccCategory::Education,
    },
    MccCode {
        code: 8244,
        description: "Business and Secretarial Schools",
        is_consumption: false,
        category: MccCategory::Education,
    },
    MccCode {
        code: 8249,
        description: "Vocational and Trade Schools",
        is_consumption: false,
        category: MccCategory::Education,
    },
    MccCode {
        code: 8299,
        description: "Schools and Educational Services (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::Education,
    },
    MccCode {
        code: 8351,
        description: "Child Care Services",
        is_consumption: true,
        category: MccCategory::Services,
    },
    MccCode {
        code: 8398,
        description: "Charitable and Social Service Organizations",
        is_consumption: false,
        category: MccCategory::Nonprofit,
    },
    MccCode {
        code: 8641,
        description: "Civic Social and Fraternal Associations",
        is_consumption: false,
        category: MccCategory::Nonprofit,
    },
    MccCode {
        code: 8651,
        description: "Political Organizations",
        is_consumption: false,
        category: MccCategory::Nonprofit,
    },
    MccCode {
        code: 8661,
        description: "Religious Organizations",
        is_consumption: false,
        category: MccCategory::Nonprofit,
    },
    MccCode {
        code: 8675,
        description: "Automobile Associations",
        is_consumption: false,
        category: MccCategory::Nonprofit,
    },
    MccCode {
        code: 8699,
        description: "Membership Organizations (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::Nonprofit,
    },
    MccCode {
        code: 8734,
        description: "Testing Laboratories (Non-Medical)",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
    MccCode {
        code: 8911,
        description: "Architectural Engineering and Surveying Services",
        is_consumption: false,
        category: MccCategory::Professional,
    },
    MccCode {
        code: 8931,
        description: "Accounting Auditing and Bookkeeping Services",
        is_consumption: false,
        category: MccCategory::Professional,
    },
    MccCode {
        code: 8999,
        description: "Professional Services (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::Professional,
    },
    MccCode {
        code: 9211,
        description: "Court Costs including Alimony and Child Support",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9222,
        description: "Fines",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9223,
        description: "Bail and Bond Payments",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9311,
        description: "Tax Payments",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9399,
        description: "Government Services (Not Elsewhere Classified)",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9401,
        description: "I-Purchasing Pilot",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9402,
        description: "Postal Services Government Only",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9405,
        description: "U.S. Federal Government Agencies or Departments",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9406,
        description: "Government-Owned Lottery (Specific Country)",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9700,
        description: "Automated Referral Service",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9702,
        description: "Emergency Services (GCAS)",
        is_consumption: false,
        category: MccCategory::Government,
    },
    MccCode {
        code: 9751,
        description: "UK Supermarkets Electronic Hot File",
        is_consumption: true,
        category: MccCategory::FoodDrink,
    },
    MccCode {
        code: 9752,
        description: "UK Petrol Stations Electronic Hot File",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 9753,
        description: "UK Petrol Stations Automated Fuel Dispensers",
        is_consumption: true,
        category: MccCategory::Automotive,
    },
    MccCode {
        code: 9754,
        description: "Gambling Ships",
        is_consumption: true,
        category: MccCategory::Entertainment,
    },
    MccCode {
        code: 9950,
        description: "Intra-Company Purchases",
        is_consumption: false,
        category: MccCategory::BusinessServices,
    },
];

/// Number of u64 words needed to cover MCC range 0..=9999.
const BITSET_WORDS: usize = 10000_usize.div_ceil(64); // = 157

/// A compact bitset (1.2 KB) where bit `n` is set iff MCC `n` is consumption.
///
/// Built lazily from [`MCC_TABLE`] on first access. Fits entirely in L1 cache.
///
/// # Implementation
///
/// Uses `std::sync::LazyLock` so initialization is thread-safe and happens
/// exactly once. Subsequent calls are a plain pointer deref + two bitops.
static CONSUMPTION_BITSET: LazyLock<[u64; BITSET_WORDS]> = LazyLock::new(|| {
    let mut bits = [0u64; BITSET_WORDS];
    for entry in MCC_TABLE.iter() {
        if entry.is_consumption {
            let idx = usize::from(entry.code);
            bits[idx / 64] |= 1u64 << (idx % 64);
        }
    }
    bits
});

/// Check consumption status via the compact bitset — O(1), ~1.2 KB, L1-friendly.
///
/// The bitset is built from [`MCC_TABLE`] on the first call and cached for the
/// lifetime of the process.
///
/// # Examples
///
/// ```
/// use bdp_misc::category::is_consumption;
///
/// assert!(is_consumption(&5411_u16));   // grocery
/// assert!(!is_consumption(&6011_u16));  // ATM
/// assert!(!is_consumption(&9999_u16));  // unknown
/// ```
#[inline]
pub fn is_consumption(code: u16) -> bool {
    let idx = usize::from(code);
    if idx >= 10000 {
        return false;
    }
    let bits = &*CONSUMPTION_BITSET;
    (bits[idx / 64] >> (idx % 64)) & 1 == 1
}

/// Generic version: check consumption via bitset from any supported input type.
#[inline]
pub fn is_consumption_query<Q: MccQuery + ?Sized>(input: &Q) -> Result<bool, MccParseError> {
    let code = input.to_mcc_code()?;
    Ok(is_consumption(code))
}

/// Look up an MCC entry by its numeric code (binary search).
#[inline]
pub fn lookup(code: u16) -> Option<&'static MccCode> {
    MCC_TABLE
        .binary_search_by_key(&code, |e| e.code)
        .ok()
        .map(|idx| &MCC_TABLE[idx])
}

// ── Flexible input parsing ──────────────────────────────────

/// Errors that can occur when parsing an MCC code from various formats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MccParseError {
    /// The input string could not be parsed as a number.
    InvalidFormat(String),
    /// The numeric value is outside the valid 0–9999 range.
    OutOfRange(i64),
}

impl fmt::Display for MccParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MccParseError::InvalidFormat(s) => write!(f, "invalid MCC format: '{s}'"),
            MccParseError::OutOfRange(n) => write!(f, "MCC value {n} out of range 0..=9999"),
        }
    }
}

impl std::error::Error for MccParseError {}

/// Trait for types that can be interpreted as an MCC code.
///
/// Implemented for: `u16`, `u32`, `u64`, `i32`, `i64`, `&str`, `String`,
/// `&String`, and `&[u8]` (UTF-8 bytes).
pub trait MccQuery {
    /// Try to convert this value into a valid MCC code (0–9999).
    fn to_mcc_code(&self) -> Result<u16, MccParseError>;
}

impl MccQuery for u16 {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self > 9999 {
            Err(MccParseError::OutOfRange(i64::from(*self)))
        } else {
            Ok(*self)
        }
    }
}

impl MccQuery for u32 {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self > 9999 {
            Err(MccParseError::OutOfRange(i64::from(*self)))
        } else {
            // Safe: value is <= 9999, which fits in u16.
            u16::try_from(*self).map_err(|_| MccParseError::OutOfRange(i64::from(*self)))
        }
    }
}

impl MccQuery for u64 {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self > 9999 {
            // Saturate to i64::MAX for values that don't fit in i64.
            let err_val = i64::try_from(*self).unwrap_or(i64::MAX);
            Err(MccParseError::OutOfRange(err_val))
        } else {
            // Safe: value is <= 9999, which fits in u16.
            u16::try_from(*self)
                .map_err(|_| MccParseError::OutOfRange(i64::try_from(*self).unwrap_or(i64::MAX)))
        }
    }
}

impl MccQuery for usize {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self > 9999 {
            // Saturate to i64::MAX for values that don't fit in i64.
            let err_val = i64::try_from(*self).unwrap_or(i64::MAX);
            Err(MccParseError::OutOfRange(err_val))
        } else {
            // Safe: value is <= 9999, which fits in u16.
            u16::try_from(*self)
                .map_err(|_| MccParseError::OutOfRange(i64::try_from(*self).unwrap_or(i64::MAX)))
        }
    }
}

impl MccQuery for i32 {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self < 0 || *self > 9999 {
            Err(MccParseError::OutOfRange(i64::from(*self)))
        } else {
            // Safe: value is in 0..=9999, which fits in u16.
            u16::try_from(*self).map_err(|_| MccParseError::OutOfRange(i64::from(*self)))
        }
    }
}

impl MccQuery for i64 {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self < 0 || *self > 9999 {
            Err(MccParseError::OutOfRange(*self))
        } else {
            // Safe: value is in 0..=9999, which fits in u16.
            u16::try_from(*self).map_err(|_| MccParseError::OutOfRange(*self))
        }
    }
}

impl MccQuery for isize {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        if *self < 0 || *self > 9999 {
            // Saturate to i64::MAX/MIN for values that don't fit in i64.
            let err_val =
                i64::try_from(*self).unwrap_or(if *self < 0 { i64::MIN } else { i64::MAX });
            Err(MccParseError::OutOfRange(err_val))
        } else {
            // Safe: value is in 0..=9999, which fits in u16.
            u16::try_from(*self)
                .map_err(|_| MccParseError::OutOfRange(i64::try_from(*self).unwrap_or(i64::MAX)))
        }
    }
}

impl MccQuery for str {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        let trimmed = self.trim();
        // Strip optional leading zeros and parse
        trimmed
            .parse::<u16>()
            .map_err(|_| MccParseError::InvalidFormat(trimmed.to_string()))
            .and_then(|n| {
                if n > 9999 {
                    Err(MccParseError::OutOfRange(i64::from(n)))
                } else {
                    Ok(n)
                }
            })
    }
}

impl MccQuery for String {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        self.as_str().to_mcc_code()
    }
}

impl MccQuery for &String {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        self.as_str().to_mcc_code()
    }
}

impl MccQuery for [u8] {
    fn to_mcc_code(&self) -> Result<u16, MccParseError> {
        std::str::from_utf8(self)
            .map_err(|_| MccParseError::InvalidFormat("<non-utf8>".into()))
            .and_then(MccQuery::to_mcc_code)
    }
}

// ── Generic convenience API ────────────────────────────────

/// Look up an MCC entry from any supported input type.
///
/// # Examples
/// ```
/// use bdp_misc::category::query;
///
/// assert!(query(&5411_u16).unwrap().is_some());      // u16 / integer
/// assert!(query("5411").unwrap().is_some());          // &str
/// assert!(query("0742").unwrap().is_some());          // leading zero
/// assert!(query(" 5812 ").unwrap().is_some());        // whitespace
/// ```
pub fn query<Q: MccQuery + ?Sized>(input: &Q) -> Result<Option<&'static MccCode>, MccParseError> {
    let code = input.to_mcc_code()?;
    Ok(lookup(code))
}

// ── Iterators ──────────────────────────────────────────────

/// Returns an iterator over all MCC codes classified as consumption.
pub fn consumption_codes() -> impl Iterator<Item = &'static MccCode> {
    MCC_TABLE.iter().filter(|c| c.is_consumption)
}

/// Returns an iterator over all MCC codes NOT classified as consumption.
pub fn non_consumption_codes() -> impl Iterator<Item = &'static MccCode> {
    MCC_TABLE.iter().filter(|c| !c.is_consumption)
}

/// Returns an iterator over all MCC codes in a given category.
pub fn codes_by_category(cat: MccCategory) -> impl Iterator<Item = &'static MccCode> {
    MCC_TABLE.iter().filter(move |c| c.category == cat)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted() {
        for w in MCC_TABLE.windows(2) {
            assert!(w[0].code < w[1].code, "table not sorted at {}", w[1].code);
        }
    }

    #[test]
    fn lookup_grocery() {
        let entry = lookup(5411).expect("5411 should exist");
        assert!(entry.is_consumption);
        assert_eq!(entry.category, MccCategory::FoodDrink);
    }

    #[test]
    fn lookup_financial() {
        let entry = lookup(6011).expect("6011 should exist");
        assert!(!entry.is_consumption);
        assert_eq!(entry.category, MccCategory::Financial);
    }

    #[test]
    fn query_various_formats() {
        // u16
        assert!(query(&5411u16).unwrap().is_some());
        // i32
        assert!(query(&5411i32).unwrap().is_some());
        // &str
        assert!(query("5411").unwrap().is_some());
        // String with whitespace
        assert!(query(&" 5411 ".to_string()).unwrap().is_some());
        // Leading zero
        assert!(query("0742").unwrap().is_some());
        // bytes
        assert!(query(b"5411".as_slice()).unwrap().is_some());
    }

    #[test]
    fn query_invalid() {
        assert!(query("not_a_number").is_err());
        assert!(query(&-1i32).is_err());
        assert!(query(&99999u32).is_err());
    }

    #[test]
    fn unknown_code_returns_none() {
        assert!(lookup(1111).is_none());
    }

    #[test]
    fn consumption_iterator() {
        let count = consumption_codes().count();
        assert!(count > 0);
        for c in consumption_codes() {
            assert!(c.is_consumption);
        }
    }
}
