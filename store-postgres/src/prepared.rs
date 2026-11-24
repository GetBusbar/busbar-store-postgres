// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! STATEMENT PREPARATION, the sibling of the request-path `pgwire` module and outside its marker: a statement is
//! prepared once per SQL text per connection, and what it keeps (its name on the connection, its parameter types,
//! its columns and the cached SQL text) is allocated then, never per op. A later run of the same
//! text finds it in the cache (`pgwire::Cache::get`) and comes nowhere near this module.

use std::sync::Arc;

use crate::pgtypes::Type;
use crate::pgwire::backend::Message;
use crate::pgwire::frontend;
use crate::pgwire::{parse_err, Cache, Client, Column, Error, Statement, STATEMENTS_KEPT};
use crate::secure::SecureVec;
use fallible_iterator::FallibleIterator;

impl Cache {
    /// Keep `stmt` for `sql`, closing the least recently run statement when the cache is full.
    pub(crate) fn insert(&mut self, sql: &str, stmt: Arc<Statement>) {
        self.tick += 1;
        let tick = self.tick;
        if let Some((_, used)) = self.by_sql.remove(sql) {
            self.by_use.remove(&used);
        } else if self.by_sql.len() >= STATEMENTS_KEPT {
            // The least recently run is the first use entry: O(log n), no sweep.
            if let Some((_, oldest)) = self.by_use.pop_first() {
                if let Some((s, _)) = self.by_sql.remove(&oldest) {
                    self.closing.push(s);
                }
            }
        }
        // The cache keeps each SQL text once per connection, when it is first prepared (off the request path).
        let sql = Arc::<str>::from(sql);
        self.by_use.insert(tick, Arc::clone(&sql));
        self.by_sql.insert(sql, (stmt, tick));
    }
}

impl Client {
    /// Prepare `sql` under a new name (the parameter and column types: one round trip, which also
    /// closes the statements the cache dropped) and cache it.
    pub(crate) async fn prepare(&mut self, sql: &str) -> Result<Arc<Statement>, Error> {
        let next = {
            let mut c = self.cache();
            c.next += 1;
            c.next
        };
        // A statement is named once, when its SQL text is first prepared on this connection.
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
        // A statement's parameter types and columns are kept once, when its SQL text is first
        // prepared on this connection: each is the exact collection the statement keeps.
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
                    // A column's name is kept once, when its statement is first prepared.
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
