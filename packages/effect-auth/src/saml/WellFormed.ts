/**
 * A single linear pass over a decoded SAML message that refuses anything
 * that is not plain, shallow, well-formed XML before node-saml parses it.
 * node-saml's `parseDomFromString` lets xmldom carry on after each error, and
 * xmldom's recovery is superlinear, so a malformed 48 KB body costs seconds of
 * synchronous CPU on an unauthenticated route. Hand-written rather than a
 * regular expression so that no input can make it backtrack.
 *
 * @internal
 */
import * as Array from "effect/Array";
import * as HashMap from "effect/HashMap";
import * as HashSet from "effect/HashSet";
import * as Option from "effect/Option";
import * as Record from "effect/Record";
import * as Result from "effect/Result";

/** The deepest element nesting accepted. A SAML Response nests about a dozen deep. */
export const MAX_ELEMENT_DEPTH = 64;

const isSpace = (code: number): boolean =>
  code === 0x20 || code === 0x09 || code === 0x0a || code === 0x0d;

const isNameStart = (code: number): boolean =>
  (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || code === 0x5f || code >= 0x80;

const isNameChar = (code: number): boolean =>
  isNameStart(code) ||
  (code >= 0x30 && code <= 0x39) ||
  code === 0x2d ||
  code === 0x2e ||
  code === 0x3a;

/** The five predefined entities and character references; nothing else is defined here. */
const KNOWN_REFERENCE = /^&(?:lt|gt|amp|quot|apos|#[0-9]{1,7}|#x[0-9A-Fa-f]{1,6});/;

/** The longest reference {@link KNOWN_REFERENCE} accepts, so a check reads a bounded slice. */
const MAX_REFERENCE_LENGTH = 10;

const hasUnknownReference = (text: string): boolean => {
  for (let at = text.indexOf("&"); at !== -1; at = text.indexOf("&", at + 1)) {
    if (!KNOWN_REFERENCE.test(text.slice(at, at + MAX_REFERENCE_LENGTH))) return true;
  }
  return false;
};

class Malformed {
  readonly message: string;
  constructor(message: string) {
    this.message = message;
  }
}

const malformed = (message: string): never => {
  throw new Malformed(`SAML message is not well-formed XML: ${message}`);
};

/** A cursor over the document; every method advances it, so the pass is linear. */
class Scanner {
  at = 0;
  readonly xml: string;
  constructor(xml: string) {
    this.xml = xml;
  }

  code(): number {
    return this.xml.charCodeAt(this.at);
  }

  skipSpace(): void {
    while (this.at < this.xml.length && isSpace(this.code())) this.at++;
  }

  name(what: string): string {
    const start = this.at;
    if (!isNameStart(this.code())) malformed(`expected ${what} at offset ${start}`);
    this.at++;
    while (this.at < this.xml.length && isNameChar(this.code())) this.at++;
    return this.xml.slice(start, this.at);
  }

  expect(char: string): void {
    if (this.xml[this.at] !== char) malformed(`expected "${char}" at offset ${this.at}`);
    this.at++;
  }

  /** Move past the next `terminator`, returning what it skipped. */
  until(terminator: string, what: string): string {
    const end = this.xml.indexOf(terminator, this.at);
    if (end === -1) malformed(`unterminated ${what}`);
    const skipped = this.xml.slice(this.at, end);
    this.at = end + terminator.length;
    return skipped;
  }

  /** The attributes of a start tag, ending on `>` or `/>`. Answers whether it closed itself. */
  attributes(): boolean {
    let seen = HashSet.empty<string>();
    for (;;) {
      const before = this.at;
      this.skipSpace();
      const code = this.code();
      if (code === 0x3e || code === 0x2f) {
        this.at++;
        if (code === 0x2f) this.expect(">");
        return code === 0x2f;
      }
      if (this.at === before) {
        malformed(`expected whitespace before an attribute at offset ${before}`);
      }
      const name = this.attribute();
      if (HashSet.has(seen, name)) malformed(`duplicate attribute "${name}"`);
      seen = HashSet.add(seen, name);
    }
  }

  /** One `name = "value"`, answering its name. */
  attribute(): string {
    const name = this.name("an attribute name");
    this.skipSpace();
    this.expect("=");
    this.skipSpace();
    const quote = this.xml[this.at];
    if (quote !== '"' && quote !== "'") malformed(`unquoted attribute "${name}"`);
    this.at++;
    const value = this.until(quote ?? '"', `attribute "${name}"`);
    if (value.includes("<")) malformed(`"<" in attribute "${name}"`);
    if (hasUnknownReference(value)) malformed(`undefined entity in attribute "${name}"`);
    this.onAttribute(name, value);
    return name;
  }

  /** Each attribute as it is passed, for a subclass that keeps some. */
  onAttribute(_name: string, _value: string): void {}
}

/** The element structure: the open elements and whether the root has closed. */
class Document extends Scanner {
  readonly open: Array<string> = [];
  rootClosed = false;

  /** Character data up to `end` (exclusive), or to the end of the input. */
  text(end: number): void {
    const text = this.xml.slice(this.at, end === -1 ? this.xml.length : end);
    if (Array.isReadonlyArrayEmpty(this.open) && text.trim() !== "") {
      malformed("text outside the root element");
    }
    if (hasUnknownReference(text)) malformed("undefined entity in text");
  }

  /** The markup after a `<`. */
  markup(): void {
    const next = this.xml[this.at];
    if (next === "!" || next === "?") this.declaration();
    else if (next === "/") this.endTag();
    else this.startTag();
  }

  /** A comment, CDATA section or processing instruction; never a `DOCTYPE`. */
  declaration(): void {
    const rest = (prefix: string) => this.xml.startsWith(prefix, this.at);
    if (rest("!--")) {
      this.at += 3;
      this.until("-->", "comment");
    } else if (rest("![CDATA[")) {
      if (Array.isReadonlyArrayEmpty(this.open)) malformed("CDATA outside the root element");
      this.at += 8;
      this.until("]]>", "CDATA section");
    } else if (rest("?")) {
      this.at += 1;
      this.until("?>", "processing instruction");
    } else {
      malformed("document type declarations are not accepted");
    }
  }

  endTag(): void {
    this.at += 1;
    const name = this.name("an end tag name");
    this.skipSpace();
    this.expect(">");
    if (this.open.pop() !== name) malformed(`end tag "${name}" does not match its start tag`);
    if (Array.isReadonlyArrayEmpty(this.open)) this.rootClosed = true;
  }

  startTag(): void {
    if (this.rootClosed) malformed("a second root element");
    const name = this.name("a tag name");
    if (this.attributes()) {
      if (Array.isReadonlyArrayEmpty(this.open)) this.rootClosed = true;
      return;
    }
    this.open.push(name);
    if (this.open.length > MAX_ELEMENT_DEPTH) {
      malformed(`elements nest deeper than ${MAX_ELEMENT_DEPTH}`);
    }
  }

  finish(): void {
    if (this.rootClosed) return;
    malformed(
      Option.match(Array.last(this.open), {
        onNone: () => "no root element",
        onSome: (name) => `"${name}" is never closed`,
      }),
    );
  }
}

/** One pass over the whole document, or why it is refused. */
const scan = (document: Document): Option.Option<string> => {
  try {
    for (;;) {
      const next = document.xml.indexOf("<", document.at);
      document.text(next);
      if (next === -1) break;
      document.at = next + 1;
      document.markup();
    }
    document.finish();
    return Option.none();
  } catch (error) {
    if (error instanceof Malformed) return Option.some(error.message);
    throw error;
  }
};

const NAMED_CHARACTERS = HashMap.make(
  ["&lt;", "<"],
  ["&gt;", ">"],
  ["&amp;", "&"],
  ["&quot;", '"'],
  ["&apos;", "'"],
);

/** The character a reference {@link KNOWN_REFERENCE} accepted stands for. */
const characterOf = (reference: string): string => {
  const named = HashMap.get(NAMED_CHARACTERS, reference);
  if (Option.isSome(named)) return named.value;
  const hexadecimal = reference.startsWith("&#x");
  const code = Number.parseInt(reference.slice(hexadecimal ? 3 : 2, -1), hexadecimal ? 16 : 10);
  return code <= 0x10ffff ? String.fromCodePoint(code) : malformed(`no character ${reference}`);
};

const unescaped = (text: string): string => text.replace(/&[^;]{1,8};/g, characterOf);

const localName = (name: string): string => name.slice(name.indexOf(":") + 1);

/** The root element's own attributes and the text of its children named `child`. */
class RootReader extends Document {
  readonly attributesRead: Array<readonly [string, string]> = [];
  readonly texts: Array<string> = [];
  readonly child: string;
  /** Where the text of the open child being read starts. */
  textFrom: Option.Option<number> = Option.none();
  constructor(xml: string, child: string) {
    super(xml);
    this.child = child;
  }

  override onAttribute(name: string, value: string): void {
    if (Array.isReadonlyArrayEmpty(this.open)) this.attributesRead.push([name, unescaped(value)]);
  }

  override startTag(): void {
    const depth = this.open.length;
    const from = this.at;
    super.startTag();
    if (depth !== 1) return;
    const name = /^[^\s/>]+/.exec(this.xml.slice(from, this.at))?.[0] ?? "";
    if (localName(name) !== this.child) return;
    if (this.open.length === depth) this.texts.push("");
    else this.textFrom = Option.some(this.at);
  }

  override endTag(): void {
    const end = this.at - 1;
    super.endTag();
    if (this.open.length !== 1 || Option.isNone(this.textFrom)) return;
    const text = this.xml.slice(this.textFrom.value, end);
    // A comment or an element inside would let two readers see two values.
    if (text.includes("<")) malformed(`markup inside "${this.child}"`);
    this.texts.push(unescaped(text).trim());
    this.textFrom = Option.none();
  }
}

/**
 * The root element's own attributes, and the text of each of its direct
 * children whose local name is `child`, in document order. Refuses what
 * {@link wellFormedProblem} refuses, and markup inside such a child. Unlike a
 * regular expression over the document, it is not misled by a tag in a
 * comment before the root. Without `child`, no text is read.
 */
export const readRoot = (
  xml: string,
  child = "",
): Result.Result<
  { readonly attributes: Readonly<Record<string, string>>; readonly texts: ReadonlyArray<string> },
  string
> => {
  const reader = new RootReader(xml, child);
  return Option.match(scan(reader), {
    onNone: () =>
      Result.succeed({
        attributes: Record.fromEntries(reader.attributesRead),
        texts: reader.texts,
      }),
    onSome: Result.fail,
  });
};

/**
 * Why `xml` is refused, or none when it is one well-formed element at most
 * {@link MAX_ELEMENT_DEPTH} deep with no document type declaration and only
 * the predefined entities. Runs in time linear in the length of `xml`.
 */
export const wellFormedProblem = (xml: string): Option.Option<string> => scan(new Document(xml));
