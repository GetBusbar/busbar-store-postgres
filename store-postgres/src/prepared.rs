// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Cold statement preparation kept outside the request-path `pgwire` module.
//! Each SQL text is prepared once per connection and served from `pgwire::Cache` thereafter.

use std::sync::Arc;

use crate::pgtypes::Type;
use crate::pgwire::backend::Message;
use crate::pgwire::frontend;
use crate::pgwire::{parse_err, Cache, Client, Column, Error, Statement, STATEMENTS_KEPT};
use crate::secure::SecureVec;
use fallible_iterator::FallibleIterator;

impl Cache {
    pub(crate) fn insert(&mut self, sql: &str, stmt: Arc<Statement>) {
        self.tick += 1;
        let tick = self.tick;
        if let Some((_, used)) = self.by_sql.remove(sql) {
            self.by_use.remove(&used);
        } else if self.by_sql.len() >= STATEMENTS_KEPT {
            // Evict least-recently-used entry in O(log n).
            if let Some((_, oldest)) = self.by_use.pop_first() {
                if let Some((s, _)) = self.by_sql.remove(&oldest) {
                    self.closing.push(s);
                }
            }
        }
        let sql = Arc::<str>::from(sql);
        self.by_use.insert(tick, Arc::clone(&sql));
        self.by_sql.insert(sql, (stmt, tick));
    }
}

impl Client {
    // Prepares `sql` and flushes any pending evicted statement closes in one round trip.
    pub(crate) async fn prepare(&mut self, sql: &str) -> Result<Arc<Statement>, Error> {
        let next = {
            let mut c = self.cache();
            c.next += 1;
            c.next
        };
        let name = format!("s{next}");
        let mut tail = SecureVec::new();
        frontend::parse(&name, sql, std::iter::empty(), &mut tail).map_err(parse_err)?;
        frontend::describe(b'S', &name, &mut tail).map_err(parse_err)?;
        frontend::sync(&mut tail);
        let mut out = SecureVec::new();
        for old in std::mem::take(&mut self.cache().closing) {
            frontend::close(b'S', &old.name, &mut out).map_err(parse_err)?;
        }
        crate::pgtypes::append(&mut out, &tail).map_err(parse_err)?;
        self.send(&out).await?;
        let mut types: Vec<Type> = Vec::new();
        let mut columns: Vec<Column> = Vec::new();
        loop {
            match self.read().await? {
                Message::CloseComplete | Message::ParseComplete | Message::NoData => {}
                Message::ParameterDescription(p) => {
                    types = p
                        .parameters()
                        .map(|oid| Ok(Type::from_oid(oid)))
                        .collect()
                        .map_err(parse_err)?;
                }
                Message::RowDescription(r) => {
                    columns = r
                        .fields()
                        .map(|f| {
                            Ok(Column {
                                name: f.name().to_owned(),
                                type_: Type::from_oid(f.type_oid()),
                            })
                        })
                        .collect()
                        .map_err(parse_err)?;
                }
                Message::ErrorResponse(e) => {
                    let err = self.response(&e);
                    let _ = self.drain().await;
                    return Err(err);
                }
                Message::ReadyForQuery(_) => break,
                _ => return Err(parse_err("unexpected message")),
            }
        }
        let stmt = Arc::new(Statement {
            name,
            types,
            columns: columns.into(),
        });
        self.cache().insert(sql, stmt.clone());
        Ok(stmt)
    }
}
