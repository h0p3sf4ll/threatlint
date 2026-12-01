'use strict';

/**
 * Messages with every cache_control removed from their blocks, as the documented cache-prefix check
 * compares them: a message whose content is a list becomes a copy whose blocks lack cache_control,
 * and any other message is returned as is.
 */
const withoutMarkers = messages =>
  messages.map(message =>
    Array.isArray(message.content)
      ? {
          ...message,
          content: message.content.map(({ cache_control: _marker, ...block }) => block),
        }
      : message,
  );

/** How many cache_control markers a value carries, at any depth. */
const countMarkers = value => JSON.stringify(value).split('"cache_control"').length - 1;

module.exports = { withoutMarkers, countMarkers };
