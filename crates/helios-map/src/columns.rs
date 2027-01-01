//! The columns a dataset's events are held in.
//!
//! A table does not have a column for every attribute OCSF defines: a class
//! has hundreds, objects nest inside themselves, and a source fills a few
//! dozen. It has the attributes its mapping writes, each stored as OCSF types
//! it, nested as OCSF nests it. Anything else an event carries goes to
//! `unmapped`, so nothing is lost for want of a column.

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow::datatypes::{DataType, Field, Fields, TimeUnit};
use helios_ocsf::{Schema, Storage};

/// How one column is held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kind {
    String,
    Integer,
    Long,
    Float,
    Boolean,
    Timestamp,
    /// Any JSON value, as text.
    Json,
    /// An object: its attributes that have columns, by name.
    Object(BTreeMap<String, Column>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Column {
    pub kind: Kind,
    pub is_array: bool,
}

/// A set of columns, as a tree with the event at its root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Columns {
    pub top: BTreeMap<String, Column>,
}

/// Why a path was given no column.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NoColumn {
    /// OCSF has no attribute at this path.
    NotInSchema,
    /// The path names an object and none of its attributes, and an object
    /// with no attributes is not a column.
    ObjectWithoutAttributes,
}

impl Columns {
    /// The columns every dataset has, whatever its mapping writes: what says
    /// which kind of event this is, when it happened, the record it came
    /// from, and what was left over. And in OCSF's `metadata`, what Helios
    /// knows of the record that the record does not say: when it was received
    /// (`logged_time`), from whom (`log_source`), how it was read
    /// (`log_format`), and anything that went wrong on the way (`debug`).
    /// And in Helios's own object, which of the nodes that share the
    /// deciding want the event (`wanted_by`), empty where none do.
    pub fn base(schema: &Schema) -> Columns {
        let mut columns = Columns::default();
        for path in [
            &["activity_id"][..],
            &["activity_name"],
            &["category_name"],
            &["category_uid"],
            &["class_name"],
            &["class_uid"],
            &[helios_ocsf::EXTENSION, "wanted_by"],
            &["metadata", "debug"],
            &["metadata", "log_format"],
            &["metadata", "log_source"],
            &["metadata", "logged_time"],
            &["metadata", "version"],
            &["raw_data"],
            &["severity"],
            &["severity_id"],
            &["time"],
            &["type_name"],
            &["type_uid"],
            &["unmapped"],
        ] {
            columns
                .add(schema, path)
                .expect("the base attributes are in every version of OCSF");
        }
        columns
    }

    /// Adds the column for one path, and the objects on the way to it.
    pub fn add<S: AsRef<str>>(&mut self, schema: &Schema, path: &[S]) -> Result<(), NoColumn> {
        // Checked whole before anything is added, so that a path which ends
        // nowhere leaves no empty objects behind.
        let leaf = schema.resolve(path).ok_or(NoColumn::NotInSchema)?;
        if matches!(leaf.storage, Storage::Object(_)) {
            return Err(NoColumn::ObjectWithoutAttributes);
        }
        let mut at = &mut self.top;
        for depth in 1..=path.len() {
            let attribute = schema
                .resolve(&path[..depth])
                .expect("a path that resolves does so at every step");
            let name = path[depth - 1].as_ref();
            let column = at.entry(name.to_string()).or_insert_with(|| Column {
                kind: match &attribute.storage {
                    Storage::String => Kind::String,
                    Storage::Integer => Kind::Integer,
                    Storage::Long => Kind::Long,
                    Storage::Float => Kind::Float,
                    Storage::Boolean => Kind::Boolean,
                    Storage::Timestamp => Kind::Timestamp,
                    Storage::Json => Kind::Json,
                    Storage::Object(_) => Kind::Object(BTreeMap::new()),
                },
                is_array: attribute.is_array,
            });
            match &mut column.kind {
                Kind::Object(children) => at = children,
                _ => break,
            }
        }
        Ok(())
    }

    /// The columns a table already has, read back from its Arrow fields. A
    /// field that is not an OCSF attribute in this version is left out: it is
    /// not something a mapping can fill, and reads as null.
    pub fn from_fields(schema: &Schema, fields: &Fields) -> Columns {
        fn walk(schema: &Schema, fields: &Fields, path: &mut Vec<String>, into: &mut Columns) {
            for field in fields {
                path.push(field.name().clone());
                let inside = match field.data_type() {
                    DataType::List(element) => element.data_type(),
                    other => other,
                };
                match inside {
                    DataType::Struct(children) => walk(schema, children, path, into),
                    _ => {
                        let _ = into.add(schema, path);
                    }
                }
                path.pop();
            }
        }
        let mut columns = Columns::default();
        walk(schema, fields, &mut Vec::new(), &mut columns);
        columns
    }

    /// Adds every column of `other`. Columns are only ever added: a table
    /// that has held an attribute keeps its column.
    pub fn merge(&mut self, other: &Columns) {
        fn merge(into: &mut BTreeMap<String, Column>, from: &BTreeMap<String, Column>) {
            for (name, column) in from {
                match into.get_mut(name) {
                    None => {
                        into.insert(name.clone(), column.clone());
                    }
                    Some(existing) => {
                        if let (Kind::Object(a), Kind::Object(b)) =
                            (&mut existing.kind, &column.kind)
                        {
                            merge(a, b);
                        }
                    }
                }
            }
        }
        merge(&mut self.top, &other.top);
    }

    /// Every column that holds a value, as dotted paths: `src_endpoint.ip`.
    pub fn paths(&self) -> Vec<String> {
        fn walk(columns: &BTreeMap<String, Column>, prefix: &str, out: &mut Vec<String>) {
            for (name, column) in columns {
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}.{name}")
                };
                match &column.kind {
                    Kind::Object(children) => walk(children, &path, out),
                    _ => out.push(path),
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.top, "", &mut out);
        out
    }

    /// The column at a dotted path, if there is one.
    pub fn get(&self, path: &str) -> Option<&Column> {
        let mut at = &self.top;
        let mut found = None;
        for name in path.split('.') {
            let column = at.get(name)?;
            found = Some(column);
            at = match &column.kind {
                Kind::Object(children) => children,
                // Nothing lies below a value.
                _ => &EMPTY,
            };
        }
        found
    }

    /// The columns as Arrow fields, in name order. Only `time` and what
    /// classifies the event are never null.
    pub fn fields(&self) -> Fields {
        fields(&self.top, true)
    }
}

static EMPTY: BTreeMap<String, Column> = BTreeMap::new();

/// The attributes Helios gives every event, so their columns are never null.
const ALWAYS: [&str; 5] = [
    "activity_id",
    "category_uid",
    "class_uid",
    "time",
    "type_uid",
];

fn fields(columns: &BTreeMap<String, Column>, top: bool) -> Fields {
    columns
        .iter()
        .map(|(name, column)| {
            let nullable = !(top && ALWAYS.contains(&name.as_str()));
            Field::new(name, data_type(column), nullable)
        })
        .collect()
}

pub(crate) fn data_type(column: &Column) -> DataType {
    let one = match &column.kind {
        Kind::String | Kind::Json => DataType::Utf8,
        Kind::Integer => DataType::Int32,
        Kind::Long => DataType::Int64,
        Kind::Float => DataType::Float64,
        Kind::Boolean => DataType::Boolean,
        Kind::Timestamp => DataType::Timestamp(TimeUnit::Microsecond, Some("+00:00".into())),
        Kind::Object(children) => DataType::Struct(fields(children, false)),
    };
    if column.is_array {
        DataType::List(Arc::new(Field::new("element", one, true)))
    } else {
        one
    }
}

#[cfg(test)]
mod tests {
    use helios_ocsf::{CURRENT, schema};

    use super::*;

    #[test]
    fn a_path_brings_the_objects_on_the_way() {
        let s = schema(CURRENT).unwrap();
        let mut columns = Columns::default();
        columns.add(s, &["src_endpoint", "ip"]).unwrap();
        columns.add(s, &["src_endpoint", "port"]).unwrap();
        columns.add(s, &["actor", "user", "name"]).unwrap();
        columns.add(s, &["observables", "value"]).unwrap();
        assert_eq!(
            columns.paths(),
            [
                "actor.user.name",
                "observables.value",
                "src_endpoint.ip",
                "src_endpoint.port"
            ]
        );
        assert_eq!(
            columns.get("src_endpoint.port").unwrap().kind,
            Kind::Integer
        );
        assert!(columns.get("observables").unwrap().is_array);
        assert!(columns.get("src_endpoint.nope").is_none());
        assert!(columns.get("src_endpoint.ip.deeper").is_none());

        assert_eq!(columns.add(s, &["bogus"]), Err(NoColumn::NotInSchema));
        assert_eq!(
            columns.add(s, &["user", "bogus"]),
            Err(NoColumn::NotInSchema)
        );
        assert_eq!(
            columns.add(s, &["user"]),
            Err(NoColumn::ObjectWithoutAttributes)
        );
        // A path that failed left nothing behind.
        assert!(columns.get("user").is_none());
    }

    #[test]
    fn columns_only_grow() {
        let s = schema(CURRENT).unwrap();
        let mut a = Columns::default();
        a.add(s, &["user", "name"]).unwrap();
        let mut b = Columns::default();
        b.add(s, &["user", "uid"]).unwrap();
        b.add(s, &["status_id"]).unwrap();
        a.merge(&b);
        assert_eq!(a.paths(), ["status_id", "user.name", "user.uid"]);
        a.merge(&Columns::default());
        assert_eq!(a.paths().len(), 3);
    }

    #[test]
    fn columns_are_read_back_from_a_tables_fields() {
        let s = schema(CURRENT).unwrap();
        let mut columns = Columns::base(s);
        for path in [
            vec!["user", "name"],
            vec!["observables", "name"],
            vec!["src_endpoint", "location", "coordinates"],
            vec!["api", "request", "data"],
        ] {
            columns.add(s, &path).unwrap();
        }
        // In whatever order the table keeps them, with whatever else it has.
        let mut fields: Vec<_> = columns.fields().iter().cloned().collect();
        fields.reverse();
        fields.push(Arc::new(Field::new("not_ocsf", DataType::Utf8, true)));
        assert_eq!(Columns::from_fields(s, &fields.into()), columns);
    }

    #[test]
    fn the_base_columns_and_their_types() {
        let s = schema(CURRENT).unwrap();
        let base = Columns::base(s);
        let fields = base.fields();
        let field = |name: &str| fields.iter().find(|f| f.name() == name).unwrap();
        assert!(!field("time").is_nullable());
        assert!(!field("class_uid").is_nullable());
        assert!(field("severity_id").is_nullable());
        assert_eq!(field("class_uid").data_type(), &DataType::Int32);
        assert_eq!(field("unmapped").data_type(), &DataType::Utf8);
        assert!(matches!(
            field("time").data_type(),
            DataType::Timestamp(TimeUnit::Microsecond, Some(_))
        ));
        let DataType::Struct(metadata) = field("metadata").data_type() else {
            panic!("metadata is an object")
        };
        let names: Vec<&str> = metadata.iter().map(|f| f.name().as_str()).collect();
        assert_eq!(
            names,
            [
                "debug",
                "log_format",
                "log_source",
                "logged_time",
                "version"
            ]
        );
        assert!(matches!(metadata[0].data_type(), DataType::List(_)));

        let mut with_list = base.clone();
        with_list.add(s, &["observables", "name"]).unwrap();
        let fields = with_list.fields();
        let observables = fields.iter().find(|f| f.name() == "observables").unwrap();
        assert!(
            matches!(observables.data_type(), DataType::List(inner) if matches!(inner.data_type(), DataType::Struct(_)))
        );
    }
}
