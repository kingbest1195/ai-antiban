import { Fragment } from "react";
import { Icon } from "../../ui";
import { parseReleaseNotesBlocks } from "../../shared/lib/releaseNotes";
import { openExternal } from "../../utils/opener";
import { Rich } from "../guides/Rich";

const LINK_TOKEN = /(\[[^\]]+\]\(https?:\/\/[^)\s]+\))/g;
const LINK_PARTS = /^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)$/;

function ReleaseNoteInline({ text }: { text: string }) {
  const normalized = text.replace(/<br\s*\/?>/gi, " ");
  return (
    <>
      {normalized.split(LINK_TOKEN).map((part, i) => {
        const match = part.match(LINK_PARTS);
        if (match) {
          const [, label, url] = match;
          return (
            <a
              key={i}
              href={url}
              className="zp-rel-md__link"
              onClick={(e) => {
                e.preventDefault();
                void openExternal(url);
              }}
            >
              <Rich text={label} />
            </a>
          );
        }
        return (
          <Fragment key={i}>
            <Rich text={part} />
          </Fragment>
        );
      })}
    </>
  );
}

export interface ReleaseNotesViewProps {
  notes: string;
}

/** Полный Markdown-рендер заметок релиза с прокруткой и отсечением служебной таблицы ссылок. */
export function ReleaseNotesView({ notes }: ReleaseNotesViewProps) {
  const blocks = parseReleaseNotesBlocks(notes);
  if (blocks.length === 0) return null;

  return (
    <div className="zp-rel--scroll zp-rel-md" data-testid="release-notes-scroll">
      {blocks.map((block, idx) => {
        switch (block.kind) {
          case "heading": {
            const Tag = block.level === 2 ? "h3" : block.level === 3 ? "h4" : "h5";
            return (
              <Tag key={idx} className={`zp-rel-md__h zp-rel-md__h--${block.level}`}>
                <ReleaseNoteInline text={block.text} />
              </Tag>
            );
          }
          case "paragraph":
            return (
              <p key={idx} className="zp-rel-md__p">
                <ReleaseNoteInline text={block.text} />
              </p>
            );
          case "ul":
            return (
              <ul key={idx} className="zp-rel zp-rel-md__ul">
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx}>
                    <Icon name="check" size={14} />
                    <span>
                      <ReleaseNoteInline text={item} />
                    </span>
                  </li>
                ))}
              </ul>
            );
          case "ol":
            return (
              <ol key={idx} className="zp-rel-md__ol">
                {block.items.map((item, itemIdx) => (
                  <li key={itemIdx}>
                    <ReleaseNoteInline text={item} />
                  </li>
                ))}
              </ol>
            );
          case "blockquote":
            return (
              <blockquote key={idx} className="zp-rel-md__quote">
                {block.lines.map((line, lineIdx) => (
                  <p key={lineIdx}>
                    <ReleaseNoteInline text={line} />
                  </p>
                ))}
              </blockquote>
            );
          case "hr":
            return <hr key={idx} className="zp-rel-md__hr" />;
        }
      })}
    </div>
  );
}
