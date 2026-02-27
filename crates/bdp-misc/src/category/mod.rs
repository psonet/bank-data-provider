mod mcc;

pub use mcc::{MccCategory, MccCode, MccQuery};

#[inline]
pub fn is_consumption<Q: MccQuery + ?Sized>(input: &Q) -> bool {
    mcc::is_consumption_query(input).ok().unwrap_or(false)
}
