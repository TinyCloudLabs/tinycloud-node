use sea_orm::{entity::prelude::*, sea_query::OnConflict, Condition, ConnectionTrait, Set};
use time::OffsetDateTime;

use crate::hash::Hash;

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel)]
#[sea_orm(table_name = "renewal_lease_stop")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub lease_cid: Hash,
    pub original_canonical: Hash,
    pub lease_expiry: Option<OffsetDateTime>,
    pub recorded_at: OffsetDateTime,
}

#[derive(Copy, Clone, Debug, EnumIter, DeriveRelation)]
pub enum Relation {}

impl ActiveModelBehavior for ActiveModel {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopState {
    None,
    SameLeaseStopped,
    OtherLeaseBlocked,
}

pub(crate) async fn record_stops<C: ConnectionTrait>(
    tx: &C,
    entries: Vec<(Hash, Hash, Option<OffsetDateTime>)>,
) -> Result<(), DbErr> {
    if entries.is_empty() {
        return Ok(());
    }
    let recorded_at = OffsetDateTime::now_utc();
    let models =
        entries.into_iter().map(
            |(lease_cid, original_canonical, lease_expiry)| ActiveModel {
                lease_cid: Set(lease_cid),
                original_canonical: Set(original_canonical),
                lease_expiry: Set(lease_expiry),
                recorded_at: Set(recorded_at),
            },
        );
    Entity::insert_many(models)
        .on_conflict(
            OnConflict::column(Column::LeaseCid)
                .update_columns([
                    Column::OriginalCanonical,
                    Column::LeaseExpiry,
                    Column::RecordedAt,
                ])
                .to_owned(),
        )
        .exec(tx)
        .await?;
    Ok(())
}

pub(crate) async fn find_stop_state<C: ConnectionTrait>(
    tx: &C,
    lease_ids: &[Hash],
    original_ids: &[Hash],
    now: OffsetDateTime,
) -> Result<StopState, DbErr> {
    let mut id_filter = Condition::any();
    if !lease_ids.is_empty() {
        id_filter = id_filter.add(Column::LeaseCid.is_in(lease_ids.iter().copied()));
    }
    if !original_ids.is_empty() {
        id_filter = id_filter.add(Column::OriginalCanonical.is_in(original_ids.iter().copied()));
    }
    if lease_ids.is_empty() && original_ids.is_empty() {
        return Ok(StopState::None);
    }
    let rows = Entity::find()
        .filter(
            Condition::all().add(id_filter).add(
                Condition::any()
                    .add(Column::LeaseExpiry.is_null())
                    .add(Column::LeaseExpiry.gt(now)),
            ),
        )
        .all(tx)
        .await?;
    if rows.iter().any(|row| lease_ids.contains(&row.lease_cid)) {
        Ok(StopState::SameLeaseStopped)
    } else if rows
        .iter()
        .any(|row| original_ids.contains(&row.original_canonical))
    {
        Ok(StopState::OtherLeaseBlocked)
    } else {
        Ok(StopState::None)
    }
}

pub(crate) async fn clear_stops<C: ConnectionTrait>(
    tx: &C,
    lease_ids: &[Hash],
    original_ids: &[Hash],
) -> Result<(), DbErr> {
    if lease_ids.is_empty() && original_ids.is_empty() {
        return Ok(());
    }
    let mut cond = Condition::any();
    if !lease_ids.is_empty() {
        cond = cond.add(Column::LeaseCid.is_in(lease_ids.iter().copied()));
    }
    if !original_ids.is_empty() {
        cond = cond.add(Column::OriginalCanonical.is_in(original_ids.iter().copied()));
    }
    Entity::delete_many().filter(cond).exec(tx).await?;
    Ok(())
}
