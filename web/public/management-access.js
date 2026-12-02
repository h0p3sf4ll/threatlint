'use strict';

// The access part of the Management page: roles, members and the page gating. It loads before
// management.js, which composes the page from the factories its parts register on
// window.ThreatlintManagement and reads no global here but window.
