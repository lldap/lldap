use crate::{sql_tables, sql_tables::DbConnection};
use sea_orm::{ConnectOptions, Database};

pub async fn get_in_memory_db() -> DbConnection {
    let mut sql_options = ConnectOptions::new("sqlite::memory:");
    sql_options.max_connections(1);
    Database::connect(sql_options).await.unwrap()
}

pub async fn get_initialized_db() -> DbConnection {
    let sql_pool = get_in_memory_db().await;
    sql_tables::init_table(&sql_pool).await.unwrap();
    sql_pool
}
