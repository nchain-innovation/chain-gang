use crate::script::interpreter::{next_op, next_op_cursor};
use crate::script::op_codes::*;
use hex;

/// How to render push-data and unknown opcodes when formatting a script.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScriptFormatStyle {
    /// Human-readable form used by `Script::string_representation`.
    StringRep { include_byte_offsets: bool },
    /// Compact form used by `Debug for Script`.
    Debug,
}

// `opcode_name` is generated from the opcode constants in `op_codes.rs` and imported
// via the glob `use` above, so the byte->name table lives in a single place.

fn append_direct_push(
    out: &mut String,
    script: &[u8],
    i: usize,
    len: u8,
    style: ScriptFormatStyle,
) {
    let data_end = i + 1 + len as usize;
    match style {
        ScriptFormatStyle::StringRep {
            include_byte_offsets,
        } => {
            out.push_str("0x");
            if include_byte_offsets {
                out.push_str(&hex::encode(&script[i..data_end]));
            } else {
                out.push_str(&hex::encode(&script[i + 1..data_end]));
            }
        }
        ScriptFormatStyle::Debug => {
            out.push_str(&format!("OP_PUSH+{len} "));
            out.push_str(&hex::encode(&script[i + 1..data_end]));
        }
    }
}

/// `OP_PUSHDATA1`, `2` or `4` at `i`, with a length field of `width` bytes
/// and the data after it. The caller has checked the push is complete.
fn append_pushdata(
    out: &mut String,
    script: &[u8],
    i: usize,
    name: &str,
    width: usize,
    style: ScriptFormatStyle,
) {
    out.push_str(name);
    out.push(' ');
    let field = &script[i + 1..i + 1 + width];
    let len = field
        .iter()
        .rev()
        .fold(0usize, |acc, &b| (acc << 8) | b as usize);
    let data = &script[i + 1 + width..i + 1 + width + len];
    match style {
        ScriptFormatStyle::StringRep { .. } => {
            out.push_str("0x");
            out.push_str(&hex::encode(field));
            out.push_str(" 0x");
        }
        ScriptFormatStyle::Debug => out.push_str(&format!("{len} ")),
    }
    out.push_str(&hex::encode(data));
}

fn append_script_op(out: &mut String, script: &[u8], i: usize, style: ScriptFormatStyle) {
    match script[i] {
        len @ 1..=75 => append_direct_push(out, script, i, len, style),
        OP_PUSHDATA1 => append_pushdata(out, script, i, "OP_PUSHDATA1", 1, style),
        OP_PUSHDATA2 => append_pushdata(out, script, i, "OP_PUSHDATA2", 2, style),
        OP_PUSHDATA4 => append_pushdata(out, script, i, "OP_PUSHDATA4", 4, style),
        byte => out.push_str(&opcode_text(byte)),
    }
}

/// What a script that ends part-way through a push prints in place of that
/// push: this, then the hex of every byte from the push opcode to the end,
/// as one token. `Script.parse_string` refuses it, so the text never parses
/// back as different bytes; decimal numbers, printed here before, did.
pub(crate) const TRUNCATED_PUSH_PREFIX: &str = "TRUNCATED:0x";

pub(crate) fn format_script(
    script: &[u8],
    style: ScriptFormatStyle,
    prefix: &str,
    suffix: &str,
) -> String {
    let mut ret = String::new();
    ret.push_str(prefix);
    let mut i = 0;

    while i < script.len() {
        if i != 0 {
            ret.push(' ');
        }
        if next_op_cursor(i, script).is_err() {
            // Nothing of the push is written by name, so its header is not
            // printed twice
            ret.push_str(TRUNCATED_PUSH_PREFIX);
            ret.push_str(&hex::encode(&script[i..]));
            break;
        }
        append_script_op(&mut ret, script, i, style);
        i = next_op(i, script);
    }

    ret.push_str(suffix);
    ret
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::script::Script;

    #[test]
    fn opcode_name_covers_chronicle_opcodes() {
        assert_eq!(opcode_name(OP_VER), Some("OP_VER"));
        assert_eq!(opcode_name(OP_SUBSTR), Some("OP_SUBSTR"));
        assert_eq!(opcode_name(OP_LSHIFTNUM), Some("OP_LSHIFTNUM"));
    }

    #[test]
    fn format_script_matches_string_representation() {
        let mut script = Script::new();
        script.append_slice(&[OP_10, OP_5, OP_DIV]);
        assert_eq!(
            script.string_representation(false),
            format_script(
                &script.0,
                ScriptFormatStyle::StringRep {
                    include_byte_offsets: false
                },
                "",
                ""
            )
        );
    }

    /// A script that ends part-way through a push prints its remaining
    /// bytes, from the push opcode on, as one `TRUNCATED:0x...` token. They
    /// used to print as decimal numbers, which parse back as different bytes
    /// (`05 01 02` printed as `5 1 2`, which parses to `OP_5 OP_1 OP_2`), and
    /// an `OP_PUSHDATA` header printed twice, once by name and once as numbers.
    #[test]
    fn truncated_push_prints_as_one_token() {
        for (script, text) in [
            (vec![0x05, 0x01, 0x02], "TRUNCATED:0x050102"),
            (vec![0x02], "TRUNCATED:0x02"),
            (vec![OP_ADD, 0x02, 0x01], "OP_ADD TRUNCATED:0x0201"),
            (vec![OP_PUSHDATA1], "TRUNCATED:0x4c"),
            (vec![OP_PUSHDATA1, 0x05, 0x01], "TRUNCATED:0x4c0501"),
            (vec![OP_PUSHDATA2, 0x01], "TRUNCATED:0x4d01"),
            (vec![OP_PUSHDATA2, 0x02, 0x00, 0xaa], "TRUNCATED:0x4d0200aa"),
            (vec![OP_PUSHDATA4, 0x01, 0x00, 0x00], "TRUNCATED:0x4e010000"),
        ] {
            let script = Script(script);
            assert_eq!(script.string_representation(false), text);
            assert_eq!(format!("{script:?}"), format!("[{text}]"));
        }
        let script = Script(vec![0x01, 0xaa, OP_PUSHDATA4, 0x02, 0x00, 0x00, 0x00, 0xbb]);
        assert_eq!(
            script.string_representation(false),
            "0xaa TRUNCATED:0x4e02000000bb"
        );
        assert_eq!(
            format!("{script:?}"),
            "[OP_PUSH+1 aa TRUNCATED:0x4e02000000bb]"
        );
        // With byte offsets the tail is the same token
        assert_eq!(
            Script(vec![OP_PUSHDATA1, 0x05, 0x01]).string_representation(true),
            "TRUNCATED:0x4c0501"
        );
    }

    #[test]
    fn format_script_matches_debug() {
        let mut script = Script::new();
        script.append_slice(&[OP_10, OP_5, OP_DIV]);
        assert_eq!(
            format!("{script:?}"),
            format_script(&script.0, ScriptFormatStyle::Debug, "[", "]")
        );
    }
}
