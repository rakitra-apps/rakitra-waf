// SPDX-License-Identifier: AGPL-3.0-only
// What the website says about the project comes from the files that already say it.
import cargo from '../../../Cargo.toml?raw';

export const repository = 'https://github.com/rakitra-apps/rakitra-waf';

export const version = /^version = "([^"]+)"/m.exec(cargo)![1]!;
