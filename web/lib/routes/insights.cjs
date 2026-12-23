'use strict';

/** In-app help and conversation history. Metrics, dashboards and trackers are in metrics.cjs. */

const fs = require('node:fs');
const path = require('node:path');
const { HELP_TOPICS, TOOLTIPS, VIDEOS } = require('../help.cjs');
const { handle } = require('../http.cjs');

const MEDIA = path.join(__dirname, '../../public/media');

function registerInsightRoutes(app, { conversations }) {
  app.get('/api/help', (_req, res) =>
    res.json({
      topics: HELP_TOPICS,
      tooltips: TOOLTIPS,
      videos: VIDEOS.map(video => ({
        ...video,
        available: fs.existsSync(path.join(MEDIA, video.file)),
      })),
    }),
  );

  app.get('/api/conversations', (req, res) =>
    res.json(
      conversations.list(typeof req.query.sessionId === 'string' ? req.query.sessionId : undefined),
    ),
  );
  app.get(
    '/api/conversations/:id',
    handle(req => conversations.get(req.params.id)),
  );
  app.delete('/api/conversations/:id', (req, res) =>
    res.status(conversations.remove(req.params.id) ? 204 : 404).end(),
  );
}

module.exports = { registerInsightRoutes };
